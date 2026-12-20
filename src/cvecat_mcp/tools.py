"""The tools, as plain async functions over a Store (no MCP here).

Every result reports what the data says, with the file it came from, when
that file was built, and a link to each record's page. Nothing here rates,
labels or judges a vulnerability on its own account.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import ATTRIBUTION, SITE, inputs
from .affected import (
    DISTRO_CAVEAT,
    DISTRO_PURL_TYPES,
    NO_VERSION,
    STATUS_MEANING,
    STATUSES,
    Verdict,
    combine,
    describe_entry,
    evaluate_entry,
    parse_purl,
    public_entry,
    squash,
    strip_subpackage_suffix,
)
from .data import Store, parse_time, record_page
from .fetch import Unavailable
from .ids import find_ids, normalize
from .snyk import Finding


class InputError(Exception):
    """The request cannot be answered as asked; the message says why."""


SOURCE_NAMES = {
    "cisa_kev": "CISA KEV",
    "cisa_ssvc": "CISA SSVC",
    "eu_kev": "EU KEV (ENISA)",
    "vulncheck_kev": "VulnCheck KEV",
    "honeypots": "CIRCL honeypots",
}
LABELS = ["Reported", "Confirmed", "Active", "Widespread"]
RATINGS = ["low", "medium", "high", "critical"]
# From the definitions on https://cve.cat/about/#risk and the published schemas.
LABEL_MEANING = {
    "Reported": "public reports only, often a single source: weak evidence",
    "Confirmed": "an official listing, or several independent reports or sensors, but no sign of exploitation now",
    "Active": "exploitation going on now",
    "Widespread": "heavy, current exploitation",
}
CHANGE_KINDS = {"kev", "tier", "epss", "risk"}
NO_SIGNAL_NOTE = (
    "IDs without a signal are not in cve.cat's indexes: cve.cat knows of no exploitation, no CISA KEV "
    "listing and no reviewed summary, and the risk score is under the index's threshold. That does not "
    "mean the vulnerability is harmless. They were not looked up, so no page is linked (url is null); "
    "most published CVEs do have a cve.cat page, which get_vulnerability can confirm."
)
MAX_INPUT_BYTES = 50 * 1024 * 1024


def _label_rank(label: Any) -> int:
    return LABELS.index(label) + 1 if label in LABELS else 0


def _rating_rank(rating: Any) -> int:
    return RATINGS.index(rating) + 1 if rating in RATINGS else 0


def _who(sources: Any) -> list[str]:
    return [SOURCE_NAMES.get(s, s) for s in sources or [] if isinstance(s, str)]


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, int(value)))


def _now_iso(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_label(value: str | None, name: str) -> int:
    if value is None or str(value).lower() == "none":
        return 0
    for i, label in enumerate(LABELS):
        if label.lower() == str(value).lower():
            return i + 1
    raise InputError(f"{name} must be one of reported, confirmed, active, widespread or none, not {value!r}.")


def _parse_rating(value: str | None, name: str) -> int:
    if value is None or str(value).lower() == "none":
        return 0
    if str(value).lower() in RATINGS:
        return RATINGS.index(str(value).lower()) + 1
    raise InputError(f"{name} must be one of low, medium, high, critical or none, not {value!r}.")


# -- Exploit and proof-of-concept links never leave this server --------------

_EXPLOIT_HOSTS = {
    "exploit-db.com",
    "packetstormsecurity.com",
    "packetstormsecurity.org",
    "packetstorm.news",
    "0day.today",
    "sploitus.com",
    "seebug.org",
    "vulhub.org",
    "gist.github.com",
    "gist.githubusercontent.com",
    "raw.githubusercontent.com",
}
_CODE_HOSTS = {"github.com", "gitlab.com", "gitee.com", "bitbucket.org", "codeberg.org"}
# On code hosts, keep advisories, fixes and releases; drop repositories,
# which for a CVE are often proof-of-concept code.
_CODE_KEEP = re.compile(
    r"/(?:-/)?(?:advisories|security/advisories|commit|commits|pull|pulls|merge_requests|"
    r"releases|compare|issues|tags|security)(?:/|$)",
    re.IGNORECASE,
)


def is_exploit_link(url: str, tags: Any = ()) -> bool:
    if any(isinstance(t, str) and t.lower() == "exploit" for t in tags or ()):
        return True
    try:
        parts = urlsplit(url)
    except ValueError:
        return True
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return True
    host = parts.hostname.lower()
    if host.startswith("www."):
        host = host[4:]
    if host in _EXPLOIT_HOSTS or any(host.endswith("." + h) for h in _EXPLOIT_HOSTS):
        return True
    if host == "rapid7.com" and parts.path.lower().startswith("/db/modules"):
        return True
    if host in _CODE_HOSTS:
        return not _CODE_KEEP.search(parts.path)
    return False


# -- check_vulnerabilities ----------------------------------------------------

_ROW_COLUMNS = [
    "id",
    "matched_via",
    "meets_criteria",
    "reasons",
    "label",
    "kev_added",
    "ransomware",
    "exploited_by",
    "rating",
    "risk",
    "epss",
    "headline",
    "package",
    "version",
    "affected_status",
    "cvecat_fixed_in",
    "fix_note",
    "affected_versions",
    "caveat",
    "fixed_in",
    "upgrade_to",
    "project",
    "scanner_id",
    "scanner_severity",
    "tldr",
    "cvss_vector",
    "cwes",
    "ssvc_automatable",
    "ssvc_technical_impact",
    "in_indexes",
    "url",
]
# Dropped from the output when every row leaves them empty.
_OPTIONAL_COLUMNS = {
    "package", "version", "affected_status", "cvecat_fixed_in", "fix_note", "affected_versions", "caveat",
    "fixed_in", "upgrade_to", "project", "scanner_id", "scanner_severity", "tldr",
}
_STATUS_RANK = {"affected": 0, "unknown": 1, "versions_not_stated": 2, None: 3}
_RULED_OUT = {"not_in_listed_ranges", "unaffected_per_source"}
COVERAGE_NOTE = (
    "Packages are matched only against records with a cve.cat signal (known exploitation, a CISA KEV "
    "listing, a reviewed summary or a high risk score). A package with no match is not shown to be free of "
    "vulnerabilities: cve.cat is not a full vulnerability database."
)
NAME_MATCH_NOTE = (
    "matched_via \"name\" means the package name equals a product or package name in a record's affected list "
    "(case and punctuation ignored), with no package URL to confirm it; check the vendor in affected_versions "
    "when a name is generic."
)
SUFFIX_MATCH_NOTE = (
    "matched_via \"name after suffix strip\" means a distro subpackage suffix (-server, -libs, -common, ...) was "
    "removed before matching, because strip_suffixes was set. The record names the stripped product, not this "
    "subpackage: check that the subpackage ships the affected code before acting on it."
)
SUFFIX_HINT = (
    "{n} package name(s) with a subpackage suffix (such as {example}) matched nothing; set strip_suffixes to also "
    "match them with the suffix removed (openssh-server to openssh)."
)


def _read_input(path: str) -> str:
    p = Path(path).expanduser()
    try:
        size = p.stat().st_size
    except OSError as exc:
        raise InputError(f"Cannot read {path}: {exc.strerror or exc}.") from exc
    if not p.is_file():
        raise InputError(f"{path} is not a file.")
    if size > MAX_INPUT_BYTES:
        raise InputError(f"{path} is larger than {MAX_INPUT_BYTES // (1024 * 1024)} MB.")
    try:
        return p.read_text("utf-8", errors="replace")
    except OSError as exc:
        raise InputError(f"Cannot read {path}: {exc.strerror or exc}.") from exc


def _upstream(version: str | None, distro: str | None) -> str | None:
    """The version to compare with upstream ranges."""
    if not version:
        return None
    if distro == "dpkg":
        return inputs.deb_upstream(version)
    if distro in ("rpm", "apk"):
        v = version.split(":", 1)[1] if re.match(r"^\d+:", version) else version
        return v.rsplit("-", 1)[0] if "-" in v else v
    return version


def _verdict_for(entries: list[dict[str, Any]], version: str | None) -> Verdict:
    return combine(evaluate_entry(e, version) for e in entries)


def _versions_text(entries: list[dict[str, Any]]) -> str:
    parts = []
    for e in entries[:6]:
        who = " ".join(x for x in (e.get("vendor"), e.get("product") or e.get("package")) if x)
        parts.append(f"{who}: {', '.join(describe_entry(e, 8)) or 'no versions stated'}")
    if len(entries) > 6:
        parts.append(f"(+{len(entries) - 6} more entries)")
    return "; ".join(parts)


def _record_details(rec: dict[str, Any] | None) -> dict[str, Any]:
    if not rec:
        return {}
    ssvc = rec.get("ssvc") if isinstance(rec.get("ssvc"), dict) else {}
    cwes = [c for c in rec.get("cwes") or [] if isinstance(c, str)]
    return {
        "cvss_vector": rec.get("cvss_vector"),
        "cwes": ", ".join(cwes) or None,
        "ssvc_automatable": ssvc.get("automatable"),
        "ssvc_technical_impact": ssvc.get("technical_impact"),
    }


async def check_vulnerabilities(
    store: Store,
    ids: list[str] | None = None,
    text: str | None = None,
    path: str | None = None,
    min_label: str | None = "active",
    kev: bool = True,
    min_rating: str | None = None,
    include_no_signal: bool = False,
    include_out_of_range: bool = False,
    strip_suffixes: bool = False,
    output: str = "json",
    max_rows: int = 500,
) -> dict[str, Any]:
    ml = _parse_label(min_label, "min_label")
    mr = _parse_rating(min_rating, "min_rating")
    if output not in ("json", "csv"):
        raise InputError("output must be json or csv.")
    max_rows = _clamp(max_rows, 1, 5000)
    if not ids and not text and not path:
        raise InputError(
            "Give ids, text (pasted scanner output, a package list or any text with CVE or GHSA IDs) or path."
        )

    findings: list[Finding] = []
    components: list[inputs.Component] = []
    invalid: list[str] = []
    formats: list[str] = []
    warnings: list[str] = []
    for raw in ids or []:
        norm = normalize(str(raw))
        if norm:
            findings.append(Finding(id=norm))
        else:
            invalid.append(str(raw)[:80])

    blobs: list[tuple[str, str]] = []
    if text:
        blobs.append(("text", text))
    if path:
        blobs.append((path, _read_input(path)))
    for name, content in blobs:
        try:
            parsed = json.loads(content)
        except ValueError:
            parsed = None
        reader = inputs.parse_json(parsed) if parsed is not None else inputs.parse_text(content)
        if reader is not None:
            findings.extend(reader.findings)
            components.extend(reader.components)
            bits = [reader.kind]
            if reader.findings or not reader.components:
                bits.append(f"{len(reader.findings)} findings with a CVE or GHSA ID")
            if reader.components:
                bits.append(f"{len(reader.components)} packages")
            formats.append(f"{name}: " + ", ".join(bits))
            warnings.extend(reader.warnings)
            if reader.without_cve_or_ghsa and not reader.warnings:
                warnings.append(
                    f"{reader.without_cve_or_ghsa} findings in {name} have no CVE or GHSA ID, so cve.cat has nothing on them."
                )
        else:
            found = find_ids(content)
            findings.extend(Finding(id=i) for i in found)
            if parsed is None:
                formats.append(f"{name}: text, {len(found)} CVE or GHSA IDs")
            else:
                formats.append(f"{name}: JSON, not a recognised format, {len(found)} CVE or GHSA IDs")
                warnings.append(
                    f"{name} was not recognised as Snyk, CycloneDX, SPDX, Grype, Trivy or OSV-Scanner output, so "
                    "every CVE and GHSA ID in it counts, including any mentioned only in descriptions."
                )

    signals = await store.signals()
    summaries = await store.summaries()
    now = store.clock()
    data_info: dict[str, Any] = {"signals": signals.describe(now), "summaries": summaries.describe(now)}

    # The affected index gives versions and record details. Matching packages
    # needs it; plain ID checks still work without it.
    index = None
    try:
        aff = await store.affected()
        index = aff.extra["index"]
        data_info["affected"] = aff.describe(now)
    except Unavailable as exc:
        if components:
            raise Unavailable(f"the affected-products index could not be read, so no package was matched ({exc})") from exc
        warnings.append(
            f"cve.cat's affected-products index could not be read ({exc}); version and record-detail columns are empty."
        )

    # Packages to signalled records.
    ruled_out = 0
    matched_components = 0
    strippable: list[str] = []
    distro_seen = False
    for comp in components:
        purl = parse_purl(comp.purl)
        found = (
            index.find(name=comp.name, purl=purl, ecosystem=comp.ecosystem, strip_suffixes=strip_suffixes)
            if index else {}
        )
        if not found:
            if not strip_suffixes and strip_subpackage_suffix(comp.name):
                strippable.append(comp.name)
            continue
        matched_components += 1
        version = _upstream(comp.version or (purl.version if purl else None), comp.distro)
        for rid, match in found.items():
            if rid not in signals.by_id:
                continue
            verdict = _verdict_for(match.entries, version)
            if verdict.status in _RULED_OUT and not include_out_of_range:
                ruled_out += 1
                continue
            f = Finding(id=rid, package=comp.name, version=comp.version, project=comp.project, purl=comp.purl,
                        ecosystem=comp.ecosystem, distro=comp.distro, matched_via=match.via)
            findings.append(f)
            distro_seen = distro_seen or bool(comp.distro)

    # One row per (ID, package, version, project).
    unique: dict[tuple, Finding] = {}
    for f in findings:
        unique.setdefault((f.id, f.package, f.version, f.project), f)
    findings = list(unique.values())

    rows: list[dict[str, Any]] = []
    no_signal: dict[str, None] = {}
    for f in findings:
        canonical, sig, summ, via = await store.resolve(f.id)
        row: dict[str, Any] = {c: None for c in _ROW_COLUMNS}
        row.update(
            id=f.id,
            package=f.package,
            version=f.version,
            fixed_in=", ".join(f.fixed_in) or None,
            upgrade_to=f.upgrade_to,
            project=f.project,
            scanner_id=f.scanner_id,
            scanner_severity=f.scanner_severity,
            matched_via=f.matched_via,
        )
        if via:
            row["matched_via"] = f"alias of {canonical}"
        if sig is None and summ is None:
            # Not in either index: the record may or may not exist, and it
            # was not looked up, so no page is linked (a guessed link can
            # 404, and 404s get addresses blocked).
            no_signal.setdefault(f.id, None)
            row["meets_criteria"] = False
            row["in_indexes"] = False
            if include_no_signal:
                rows.append(row)
            continue
        src = sig or {}
        label = src.get("label") if sig else (summ or {}).get("risk_label")
        kev_added = src.get("kev_added") if sig else (summ or {}).get("kev_added")
        rating = src.get("rating") if sig else (summ or {}).get("bucket")
        reasons = []
        if ml and _label_rank(label) >= ml:
            reasons.append(f"label {label}")
        if kev and kev_added:
            reasons.append("in CISA KEV")
        if mr and _rating_rank(rating) >= mr:
            reasons.append(f"rated {rating} by cve.cat")
        row.update(
            in_indexes=True,
            url=record_page(canonical),
            meets_criteria=bool(reasons),
            reasons="; ".join(reasons) or None,
            label=label,
            kev_added=kev_added,
            ransomware=bool(src.get("ransomware")) or None,
            exploited_by=", ".join(_who(src.get("exploited_by") if sig else (summ or {}).get("exploited_by"))) or None,
            rating=rating,
            risk=src.get("risk") if sig else (summ or {}).get("risk"),
            epss=src.get("epss") if sig else (summ or {}).get("epss"),
            headline=(summ or {}).get("headline"),
            tldr=(summ or {}).get("tldr"),
        )
        if index is not None:
            row.update(_record_details(index.by_id.get(canonical)))
            if f.package:
                match = index.find(
                    name=f.package, purl=parse_purl(f.purl), ecosystem=f.ecosystem, strip_suffixes=strip_suffixes
                ).get(canonical)
                if match:
                    verdict = _verdict_for(match.entries, _upstream(f.version, f.distro))
                    row.update(
                        affected_status=verdict.status,
                        cvecat_fixed_in=verdict.fixed_in,
                        fix_note=verdict.fix_note,
                        affected_versions=_versions_text(match.entries),
                    )
                    if f.distro:
                        row["caveat"] = DISTRO_CAVEAT
                    if f.matched_via is None and f.package:
                        row["matched_via"] = row["matched_via"] or f"package {match.via}"
        rows.append(row)

    rows.sort(
        key=lambda r: (
            not r["meets_criteria"],
            _STATUS_RANK.get(r["affected_status"], 4),
            -_label_rank(r["label"]),
            0 if r["kev_added"] else 1,
            -(r["risk"] or 0),
            r["id"],
            r["package"] or "",
        )
    )
    ids_meeting = {r["id"] for r in rows if r["meets_criteria"]}
    ids_other = {r["id"] for r in rows if not r["meets_criteria"] and r["id"] not in no_signal}
    by_label: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for r in rows:
        if r["label"]:
            by_label[r["label"]] = by_label.get(r["label"], 0) + 1
        if r["affected_status"]:
            by_status[r["affected_status"]] = by_status.get(r["affected_status"], 0) + 1

    crit = f"label {LABELS[ml - 1].lower()} or above" if ml else "no label threshold"
    if kev:
        crit += ", or in CISA KEV"
    if mr:
        crit += f", or rated {RATINGS[mr - 1]} or above by cve.cat"

    columns = [c for c in _ROW_COLUMNS if c not in _OPTIONAL_COLUMNS or any(r[c] is not None for r in rows)]
    truncated = len(rows) > max_rows
    shown = [{c: r[c] for c in columns} for r in rows[:max_rows]]

    summary: dict[str, Any] = {
        "ids_checked": len({f.id for f in findings}),
        "findings": len(findings),
        "ids_meeting_criteria": len(ids_meeting),
        "ids_with_weaker_signals": len(ids_other),
        "ids_without_signal": len(no_signal),
        "rows_by_label": by_label,
    }
    if components:
        summary.update(
            packages_read=len(components),
            packages_matched=matched_components,
            matches_out_of_range=ruled_out,
        )
    if by_status:
        summary["rows_by_affected_status"] = by_status
    result: dict[str, Any] = {
        "data": data_info,
        "criteria": crit,
        "input": {"read": formats or ["ids"], "invalid_ids": invalid, "warnings": warnings},
        "summary": summary,
        "label_meanings": LABEL_MEANING,
    }
    if by_status:
        result["affected_status_meanings"] = {k: STATUS_MEANING[k] for k in by_status}
    if components:
        result["coverage_note"] = COVERAGE_NOTE
        if ruled_out and not include_out_of_range:
            result["out_of_range_note"] = (
                f"{ruled_out} package matches were left out because the version is not in the ranges the source "
                "states, or the source states it is unaffected; set include_out_of_range to list them."
            )
        if any(r["matched_via"] and r["matched_via"].startswith("name") for r in rows):
            result["name_match_note"] = NAME_MATCH_NOTE
        if any(r["matched_via"] and "suffix strip" in r["matched_via"] for r in rows):
            result["suffix_match_note"] = SUFFIX_MATCH_NOTE
        if strippable:
            result["suffix_hint"] = SUFFIX_HINT.format(n=len(set(strippable)), example=strippable[0])
    if distro_seen or any(r["caveat"] for r in rows):
        warnings.append(
            "Distro packages (rpm, dpkg, apk) were compared with upstream version ranges. Distros backport fixes "
            "without changing the upstream version, so an 'affected' result may already be fixed in the distro "
            "build; check the distro's own advisory."
        )
    if output == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(columns)
        for r in shown:
            writer.writerow(["" if r[c] is None else r[c] for c in columns])
        result["csv"] = buf.getvalue()
    else:
        result["rows"] = shown
    if truncated:
        result["truncated"] = f"Showing {max_rows} of {len(rows)} rows; raise max_rows to see more."
    if not include_no_signal:
        result["ids_without_signal"] = list(no_signal)[:500]
    if no_signal:
        result["note_without_signal"] = NO_SIGNAL_NOTE
    result["attribution"] = ATTRIBUTION
    return result


# -- find_by_product -------------------------------------------------------------


async def find_by_product(
    store: Store,
    product: str | None = None,
    vendor: str | None = None,
    version: str | None = None,
    purl: str | None = None,
    ecosystem: str | None = None,
    min_label: str | None = "active",
    kev: bool = True,
    min_rating: str | None = None,
    only_meeting_criteria: bool = False,
    include_out_of_range: bool = False,
    strip_suffixes: bool = False,
    output: str = "json",
    max_rows: int = 500,
) -> dict[str, Any]:
    ml = _parse_label(min_label, "min_label")
    mr = _parse_rating(min_rating, "min_rating")
    if output not in ("json", "csv"):
        raise InputError("output must be json or csv.")
    max_rows = _clamp(max_rows, 1, 5000)
    product = (product or "").strip() or None
    vendor = (vendor or "").strip() or None
    version = (version or "").strip() or None
    parsed_purl = None
    if purl:
        parsed_purl = parse_purl(purl.strip())
        if parsed_purl is None:
            raise InputError(f"{purl!r} is not a package URL (for example pkg:pypi/django@4.2.1).")
        version = version or parsed_purl.version
    if not product and not parsed_purl and not vendor:
        raise InputError("Give a product (or package) name, a package URL, or a vendor.")
    for value, what in ((product, "product"), (vendor, "vendor"), (version, "version")):
        if value and len(value) > 200:
            raise InputError(f"{what} is too long.")

    signals = await store.signals()
    summaries = await store.summaries()
    aff = await store.affected()
    index = aff.extra["index"]
    now = store.clock()
    data_info = {
        "affected": aff.describe(now),
        "signals": signals.describe(now),
        "summaries": summaries.describe(now),
    }
    if aff.generated_at != signals.generated_at:
        data_info["note"] = (
            "The affected index and the signals index come from different builds (one was refreshed between "
            "requests); rows join on ID, so this only matters for records added or dropped in between."
        )

    found = index.find(name=product, vendor=vendor, purl=parsed_purl, ecosystem=ecosystem,
                       strip_suffixes=strip_suffixes)
    found = {rid: m for rid, m in found.items() if rid in signals.by_id}
    asked = {k: v for k, v in (("product", product), ("vendor", vendor), ("version", version), ("purl", purl),
                               ("ecosystem", ecosystem)) if v}
    asked_name = product or (parsed_purl.name if parsed_purl else None)
    if strip_suffixes:
        asked["strip_suffixes"] = True
    if not found:
        no_match = {
            "data": data_info,
            "asked": asked,
            "status": "no_match",
            "message": (
                "No record with a cve.cat signal names this product. Names must match exactly (case and punctuation "
                "ignored); try one of the candidates. No match is not an all-clear: " + COVERAGE_NOTE
            ),
            "candidates": index.candidates(asked_name, vendor),
            "attribution": ATTRIBUTION,
        }
        if not strip_suffixes and strip_subpackage_suffix(asked_name):
            no_match["suffix_hint"] = SUFFIX_HINT.format(n=1, example=asked_name)
        return no_match

    rows = []
    ruled_out: dict[str, int] = {}
    products: dict[tuple[str, str], int] = {}
    for rid, match in found.items():
        verdict = _verdict_for(match.entries, version)
        if verdict.status in _RULED_OUT and not include_out_of_range:
            ruled_out[verdict.status] = ruled_out.get(verdict.status, 0) + 1
            continue
        sig = signals.by_id[rid]
        summ = summaries.by_id.get(rid) or {}
        reasons = []
        if ml and _label_rank(sig.get("label")) >= ml:
            reasons.append(f"label {sig.get('label')}")
        if kev and sig.get("kev_added"):
            reasons.append("in CISA KEV")
        if mr and _rating_rank(sig.get("rating")) >= mr:
            reasons.append(f"rated {sig.get('rating')} by cve.cat")
        if only_meeting_criteria and not reasons:
            continue
        for e in match.entries:
            key = (str(e.get("vendor") or ""), str(e.get("product") or e.get("package") or ""))
            products[key] = products.get(key, 0) + 1
        row = {
            "id": rid,
            "affected_status": verdict.status,
            "fixed_in": verdict.fixed_in,
            "fix_note": verdict.fix_note,
            "meets_criteria": bool(reasons),
            "reasons": "; ".join(reasons) or None,
            "label": sig.get("label"),
            "kev_added": sig.get("kev_added"),
            "ransomware": bool(sig.get("ransomware")) or None,
            "exploited_by": ", ".join(_who(sig.get("exploited_by"))) or None,
            "rating": sig.get("rating"),
            "risk": sig.get("risk"),
            "epss": sig.get("epss"),
            "headline": summ.get("headline"),
            "matched_via": match.via,
            "affected_versions": _versions_text(match.entries),
            **_record_details(index.by_id.get(rid)),
            "url": record_page(rid),
        }
        rows.append(row)

    rows.sort(
        key=lambda r: (
            _STATUS_RANK.get(r["affected_status"], 3),
            not r["meets_criteria"],
            -_label_rank(r["label"]),
            0 if r["kev_added"] else 1,
            -(r["risk"] or 0),
            r["id"],
        )
    )
    by_status: dict[str, int] = {}
    for r in rows:
        by_status[r["affected_status"]] = by_status.get(r["affected_status"], 0) + 1
    vendors_seen = sorted({v for v, _ in products if v})
    truncated = len(rows) > max_rows
    shown = rows[:max_rows]

    result: dict[str, Any] = {
        "data": data_info,
        "asked": asked,
        "status": "found",
        "summary": {
            "records_matched": len(found),
            "rows": len(rows),
            "rows_by_affected_status": by_status,
            "rows_meeting_criteria": sum(1 for r in rows if r["meets_criteria"]),
            "left_out_by_version": ruled_out,
        },
        "matched_products": [
            {"vendor": v or None, "product": p, "entries": n}
            for (v, p), n in sorted(products.items(), key=lambda x: -x[1])[:20]
        ],
        "affected_status_meanings": {k: STATUS_MEANING[k] for k in by_status},
        "coverage_note": COVERAGE_NOTE,
        "label_meanings": LABEL_MEANING,
    }
    if len(vendors_seen) > 1 and not vendor:
        result["vendor_note"] = (
            f"{len(vendors_seen)} vendors use this name ({', '.join(vendors_seen[:8])}); pass vendor to narrow."
        )
    if any(r["matched_via"].startswith("name") for r in rows):
        result["name_match_note"] = NAME_MATCH_NOTE
    if any("suffix strip" in r["matched_via"] for r in rows):
        result["suffix_match_note"] = SUFFIX_MATCH_NOTE
    if ruled_out and not include_out_of_range:
        result["out_of_range_note"] = (
            "Records whose stated ranges leave this version out, or whose source states it unaffected, are counted "
            "in left_out_by_version; set include_out_of_range to list them."
        )
    if version is None:
        result["version_note"] = "No version given: every signalled record for the product is listed, of any age."
    if parsed_purl and parsed_purl.type in DISTRO_PURL_TYPES:
        result["caveat"] = DISTRO_CAVEAT
    if output == "csv":
        columns = list(rows[0].keys()) if rows else ["id"]
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(columns)
        for r in shown:
            writer.writerow(["" if r[c] is None else r[c] for c in columns])
        result["csv"] = buf.getvalue()
    else:
        result["rows"] = shown
    if truncated:
        result["truncated"] = f"Showing {max_rows} of {len(rows)} rows; raise max_rows to see more."
    result["attribution"] = ATTRIBUTION
    return result


# -- get_vulnerability ---------------------------------------------------------


def _statements(items: Any) -> list[dict[str, Any]]:
    out = []
    for item in items or []:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            out.append({"text": item["text"], "sources": item.get("sources") or []})
    return out


def _writeup(w: dict[str, Any]) -> dict[str, Any]:
    sources = []
    for s in w.get("sources") or []:
        if not isinstance(s, dict):
            continue
        url = s.get("url") if isinstance(s.get("url"), str) and not is_exploit_link(s["url"]) else None
        sources.append({"n": s.get("n"), "title": s.get("title"), "url": url})
    tldr = w.get("tldr") if isinstance(w.get("tldr"), dict) else {}
    exploitation = w.get("exploitation") if isinstance(w.get("exploitation"), dict) else {}
    return {
        "rating": w.get("bucket"),
        "rating_note": w.get("rating_note"),
        "headline": w.get("headline"),
        "reviewed_at": w.get("reviewed_at"),
        "revision": w.get("revision"),
        "tldr": tldr.get("text"),
        "blast_radius": _statements(w.get("blast_radius")),
        "exploitation": exploitation.get("text"),
        "remediation": _statements(w.get("remediation")),
        "workarounds": _statements(w.get("workarounds")),
        "detection": _statements(w.get("detection")),
        "sources": sources,
    }


def _public_code(exploits: Any) -> dict[str, Any] | None:
    """What exploit code is public, as counts and dates only: never links."""
    if not isinstance(exploits, dict):
        return None
    out: dict[str, Any] = {}
    msf = exploits.get("metasploit")
    if isinstance(msf, dict):
        modules = [m for m in msf.get("modules") or [] if isinstance(m, dict)]
        ranks = [m.get("rank") for m in modules if m.get("rank")]
        out["metasploit"] = {
            "modules": len(modules),
            "exploit_modules": sum(1 for m in modules if m.get("type") == "exploit"),
            "best_rank": max(
                ranks,
                key=lambda r: ["manual", "low", "average", "normal", "good", "great", "excellent"].index(r)
                if r in ["manual", "low", "average", "normal", "good", "great", "excellent"]
                else -1,
            )
            if ranks
            else None,
            "first_seen": msf.get("first_seen"),
        }
    edb = exploits.get("exploitdb")
    if isinstance(edb, dict):
        out["exploitdb"] = {
            "entries": edb.get("count", len(edb.get("entries") or [])),
            "first_seen": edb.get("first_seen"),
            "before_cve": edb.get("before_cve"),
        }
    nuc = exploits.get("nuclei")
    if isinstance(nuc, dict):
        out["scanner_templates"] = {
            "nuclei": len(nuc.get("templates") or []),
            "first_seen": nuc.get("first_seen"),
        }
    poc = exploits.get("poc_github")
    if isinstance(poc, dict):
        out["github_repos_naming_it"] = {
            "repos": poc.get("repos"),
            "first_seen": poc.get("first_seen"),
            "note": "Counted, never linked: many are scanners, detections or fakes.",
        }
    return out or None


async def get_vulnerability(store: Store, vuln_id: str) -> dict[str, Any]:
    norm = normalize(vuln_id or "")
    if not norm:
        raise InputError(f"{vuln_id!r} is not a vulnerability ID (for example CVE-2024-3400 or GHSA-xxxx-xxxx-xxxx).")
    canonical, sig, summ, via = await store.resolve(norm)
    signals = await store.signals()
    now = store.clock()
    base: dict[str, Any] = {"id": canonical, "url": None}
    if via:
        base["matched_via"] = f"{norm} is an alias of {canonical}"

    fetched, problem = await store.record(canonical, indexed=sig is not None or summ is not None)
    if fetched is None:
        base["data"] = {"signals": signals.describe(now)}
        if problem == "not_found":
            base["status"] = "not_found"
            base["message"] = (
                f"cve.cat has no record for {canonical}: it may be rejected, reserved but not yet published, "
                "or published within the last hour or so."
            )
        else:
            base["status"] = "not_checked"
            base["message"] = (
                f"{canonical} has no signal and no reviewed summary in cve.cat's indexes (no known exploitation, "
                f"not in CISA KEV, risk score under the threshold). The full record was {problem}."
            )
        base["url_note"] = "No page is linked: this record is not known to exist on cve.cat."
        base["attribution"] = ATTRIBUTION
        return base

    r = fetched.data if isinstance(fetched.data, dict) else {}
    if r.get("schema_version") not in (1, "1"):
        raise Unavailable(f"{fetched.url} is not a version 1 record.")
    exploited = r.get("exploited") if isinstance(r.get("exploited"), dict) else None
    risk = r.get("risk") if isinstance(r.get("risk"), dict) else None
    kev = r.get("kev") if isinstance(r.get("kev"), dict) else None
    catalogs = r.get("catalogs") if isinstance(r.get("catalogs"), dict) else {}
    sightings = r.get("sightings") if isinstance(r.get("sightings"), dict) else {}

    exploitation: dict[str, Any] = {"known": exploited is not None}
    if exploited:
        exploitation.update(
            level=exploited.get("level"),
            since=exploited.get("since"),
            reported_by=_who(exploited.get("sources")),
        )
    if kev:
        exploitation["cisa_kev"] = {
            "date_added": kev.get("date_added"),
            "due_date": kev.get("due_date"),
            "known_ransomware_use": kev.get("known_ransomware_use"),
            "required_action": kev.get("required_action"),
        }
    eu = catalogs.get("eu_kev")
    if isinstance(eu, dict):
        exploitation["eu_kev"] = {k: eu.get(k) for k in ("date_added", "euvd_id", "url")}
    vc = catalogs.get("vulncheck_kev")
    if isinstance(vc, dict):
        exploitation["vulncheck_kev"] = {
            k: vc.get(k) for k in ("date_added", "first_report", "reports", "ransomware", "cisa_date_added")
        }
    honeypots = [
        {k: h.get(k) for k in ("label", "days", "first", "last")}
        for h in sightings.get("honeypots") or []
        if isinstance(h, dict)
    ]
    if honeypots:
        exploitation["honeypots"] = honeypots
    if isinstance(sightings.get("reported_exploited"), dict):
        exploitation["unverified_posts_reporting_exploitation"] = sightings["reported_exploited"]
    if isinstance(r.get("ssvc"), dict):
        exploitation["cisa_ssvc"] = r["ssvc"]

    refs = [x for x in r.get("references") or [] if isinstance(x, dict) and isinstance(x.get("url"), str)]
    kept = [x["url"] for x in refs if not is_exploit_link(x["url"], x.get("tags"))]
    affected = []
    for a in r.get("affected") or []:
        if not isinstance(a, dict):
            continue
        if any(k in a for k in ("ranges", "exact_versions", "unaffected")):
            entry = public_entry(a)
        else:  # a record without the structured fields: the readable strings
            versions = a.get("versions") if isinstance(a.get("versions"), list) else []
            entry = {k: a.get(k) for k in ("vendor", "product", "ecosystem", "package") if a.get(k)}
            entry["versions"] = versions[:20]
            if len(versions) > 20:
                entry["versions_total"] = len(versions)
        affected.append(entry)

    description = r.get("description") if isinstance(r.get("description"), str) else None
    if description and len(description) > 3000:
        description = description[:3000] + "... (truncated; see the record page)"

    result = {
        **base,
        "url": record_page(canonical),
        "status": "found",
        "title": r.get("title"),
        "state": r.get("state"),
        "assigner": r.get("assigner"),
        "published": r.get("published"),
        "modified": r.get("modified"),
        "aliases": r.get("aliases") or [],
        "risk": (
            {
                "score": risk.get("score"),
                "label": risk.get("label"),
                "label_meaning": LABEL_MEANING.get(risk.get("label")),
                "method": "https://cve.cat/about/#risk",
            }
            if risk
            else None
        ),
        "exploitation": exploitation,
        "epss": r.get("epss"),
        "cvss": r.get("cvss"),
        "cwes": r.get("cwes") or [],
        "summary": _writeup(r["writeup"]) if isinstance(r.get("writeup"), dict) else None,
        "summary_note": None
        if isinstance(r.get("writeup"), dict)
        else "No reviewed cve.cat summary for this record; the fields above are source data.",
        "public_exploit_code": _public_code(r.get("exploits")),
        "description": description,
        "affected": affected[:25],
        "affected_total": len(affected),
        "references": kept[:25],
        "references_total": len(kept),
        "references_left_out": len(refs) - len(kept),
        "data": {
            "file": fetched.url,
            "retrieved_at": _now_iso(fetched.checked_at),
            "signals": signals.describe(now),
        },
        "attribution": ATTRIBUTION,
    }
    if result["references_left_out"]:
        result["references_note"] = (
            "Links to exploit code and proof-of-concept repositories are left out on purpose."
        )
    if fetched.from_cache_after_error:
        result["data"]["warning"] = fetched.from_cache_after_error
    if result["summary_note"] is None:
        del result["summary_note"]
    return result


# -- recent_changes ------------------------------------------------------------


def _describe_change(c: dict[str, Any]) -> str:
    kind, old, new = c.get("kind"), c.get("from"), c.get("to")
    if kind == "kev":
        return f"added to CISA KEV ({new})"
    if kind == "tier":
        return f"risk label {old or 'none'} to {new}"
    if kind == "epss" and isinstance(old, (int, float)) and isinstance(new, (int, float)):
        return f"EPSS {old * 100:.1f}% to {new * 100:.1f}%"
    if kind == "risk":
        return f"risk score {old} to {new}"
    return f"{kind}: {old} to {new}"


async def recent_changes(
    store: Store,
    days: int = 7,
    kinds: list[str] | None = None,
    ids: list[str] | None = None,
    min_rating: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    days = _clamp(days, 1, 30)
    limit = _clamp(limit, 1, 1000)
    mr = _parse_rating(min_rating, "min_rating")
    want_kinds = {k.lower() for k in kinds} if kinds else CHANGE_KINDS
    bad = want_kinds - CHANGE_KINDS
    if bad:
        raise InputError(f"kinds must be among kev, tier, epss, risk; not {', '.join(sorted(bad))}.")
    want_ids = None
    if ids:
        want_ids = {n for n in (normalize(str(i)) for i in ids) if n}

    changes = await store.changes()
    signals = await store.signals()
    summaries = await store.summaries()
    now = store.clock()
    cutoff = datetime.fromtimestamp(now, timezone.utc) - timedelta(days=days)

    rows = []
    counts: dict[str, int] = {}
    for c in changes.rows:
        at = parse_time(c.get("at"))
        if at is None or at < cutoff or c.get("kind") not in want_kinds:
            continue
        vid = c.get("id")
        if not isinstance(vid, str) or (want_ids is not None and vid not in want_ids):
            continue
        if mr and _rating_rank(c.get("rating")) < mr:
            continue
        sig = signals.by_id.get(vid) or {}
        counts[c["kind"]] = counts.get(c["kind"], 0) + 1
        rows.append(
            {
                "at": c.get("at"),
                "id": vid,
                "kind": c.get("kind"),
                "change": _describe_change(c),
                "from": c.get("from"),
                "to": c.get("to"),
                "rating": c.get("rating"),
                "label_now": sig.get("label"),
                "risk_now": sig.get("risk"),
                "epss_now": sig.get("epss"),
                "kev_added": sig.get("kev_added"),
                "exploited_by": ", ".join(_who(sig.get("exploited_by"))) or None,
                "headline": (summaries.by_id.get(vid) or {}).get("headline"),
                "rolled_up": c.get("rolled_up") or None,
                "url": record_page(vid),
            }
        )
    result = {
        "data": {"changes": changes.describe(now), "signals": signals.describe(now)},
        "window": f"last {days} days (the file keeps 30; tracking began {changes.extra.get('tracking_since')})",
        "rules": changes.extra.get("rules"),
        "kinds": {
            "kev": "added to CISA KEV",
            "tier": "risk label rose (to Active or Widespread, or a first label of Confirmed or higher)",
            "epss": "EPSS rose by the rules' epss_points percentage points",
            "risk": "risk score rose by risk_rise_percent, when nothing else moved",
        },
        "counts": counts,
        "rows": rows[:limit],
        "attribution": ATTRIBUTION,
    }
    if len(rows) > limit:
        result["truncated"] = f"Showing {limit} of {len(rows)} changes."
    return result


# -- search_summaries ------------------------------------------------------------


async def search_summaries(
    store: Store,
    query: str | None = None,
    rating: str | None = None,
    exploited: bool | None = None,
    kev: bool | None = None,
    min_label: str | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    limit = _clamp(limit, 1, 200)
    mr = _parse_rating(rating, "rating")
    ml = _parse_label(min_label, "min_label")
    summaries = await store.summaries()
    now = store.clock()
    terms = [t for t in re.split(r"\s+", (query or "").lower()) if t]

    hits = []
    for s in summaries.rows:
        if mr and _rating_rank(s.get("bucket")) < mr:
            continue
        if exploited is not None and bool(s.get("exploited")) != exploited:
            continue
        if kev is not None and bool(s.get("kev")) != kev:
            continue
        if ml and _label_rank(s.get("risk_label")) < ml:
            continue
        score = 0
        if terms:
            strong = " ".join(
                [str(s.get("id", "")), str(s.get("headline", "")), " ".join(map(str, s.get("products") or [])),
                 " ".join(map(str, s.get("aliases") or []))]
            ).lower()
            weak = str(s.get("tldr", "")).lower()
            if not all(t in strong or t in weak for t in terms):
                continue
            score = sum(3 if t in strong else 1 for t in terms)
        hits.append((score, s))

    if terms:
        hits.sort(key=lambda h: (-h[0], -(h[1].get("risk") or 0), h[1].get("id", "")))
    else:
        hits.sort(key=lambda h: str(h[1].get("reviewed_at") or ""), reverse=True)

    rows = [
        {
            "id": s.get("id"),
            "rating": s.get("bucket"),
            "headline": s.get("headline"),
            "tldr": s.get("tldr"),
            "products": s.get("products") or [],
            "label": s.get("risk_label"),
            "risk": s.get("risk"),
            "kev_added": s.get("kev_added"),
            "exploited_by": _who(s.get("exploited_by")),
            "epss": s.get("epss"),
            "cvss": s.get("cvss"),
            "published": s.get("published"),
            "reviewed_at": s.get("reviewed_at"),
            "url": s.get("url") or record_page(str(s.get("id"))),
        }
        for _, s in hits[:limit]
    ]
    return {
        "data": {"summaries": summaries.describe(now)},
        "searched": f"{len(summaries.rows)} reviewed summaries (records without a summary are not searched)",
        "matches": len(hits),
        "order": "best match, then risk" if terms else "most recently reviewed first",
        "rows": rows,
        "note": "rating is the cve.cat rating: a reviewer's judgment, not CVSS.",
        "attribution": ATTRIBUTION,
    }


# -- vendor_activity -------------------------------------------------------------


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


async def vendor_activity(store: Store, vendor: str, limit: int = 30) -> dict[str, Any]:
    limit = _clamp(limit, 1, 30)
    if not vendor or not vendor.strip():
        raise InputError("Give a vendor name or slug.")
    vendors = await store.vendors()
    now = store.clock()
    want = vendor.strip()
    squashed = _squash(want)

    match = vendors.by_id.get(want.lower())
    if match is None:
        exact = [v for v in vendors.rows if _squash(str(v.get("name", ""))) == squashed]
        match = exact[0] if len(exact) == 1 else None
        if match is None:
            partial = exact or [
                v for v in vendors.rows
                if squashed and (squashed in _squash(str(v.get("name", ""))) or squashed in str(v.get("slug", "")))
            ]
            if len(partial) == 1:
                match = partial[0]
            else:
                partial.sort(key=lambda v: -(v.get("records") or 0))
                return {
                    "data": {"vendors": vendors.describe(now)},
                    "status": "ambiguous" if partial else "no_match",
                    "message": (
                        f"{len(partial)} vendors match {want!r}; call again with one of these slugs."
                        if partial
                        else f"No vendor feed matches {want!r}. Vendors get a feed with "
                        f"{vendors.extra.get('min_records')} or more records, or any known exploited."
                    ),
                    "candidates": [
                        {k: v.get(k) for k in ("slug", "name", "records", "exploited", "kev")} for v in partial[:15]
                    ],
                    "attribution": ATTRIBUTION,
                }
    if match.get("same_as") and match["same_as"] in vendors.by_id:
        match = vendors.by_id[match["same_as"]]

    feed = await store.vendor(match["slug"])
    signals = await store.signals()

    def now_cols(vid: Any) -> dict[str, Any]:
        sig = signals.by_id.get(vid) if isinstance(vid, str) else None
        sig = sig or {}
        return {
            "label_now": sig.get("label"),
            "risk_now": sig.get("risk"),
            "kev_added": sig.get("kev_added"),
            "rating": sig.get("rating"),
        }

    entries = []
    for e in feed.rows[:limit]:
        row = {"at": e.get("at"), "kind": e.get("kind"), "id": e.get("id"), "title": e.get("title")}
        if e.get("id"):
            row.update(now_cols(e["id"]))
            row["url"] = record_page(e["id"])
        if isinstance(e.get("changes"), list):
            row["changes"] = [
                {"id": c.get("id"), "change": _describe_change(c)} for c in e["changes"] if isinstance(c, dict)
            ][:20]
        entries.append(row)

    return {
        "data": {"vendor_feed": feed.describe(now) | {"updated": feed.extra.get("updated")}, "signals": signals.describe(now)},
        "vendor": {
            "name": match.get("name"),
            "slug": match.get("slug"),
            "records": match.get("records"),
            "exploited": match.get("exploited"),
            "kev": match.get("kev"),
            "atom_feed": f"{SITE}/feeds/vendors/{match.get('slug')}.xml",
            "push_topic": match.get("push_topic"),
        },
        "entries": entries,
        "entry_kinds": {
            "record": "a new CVE record",
            "summary": "a cve.cat summary approved",
            "change": "changes to one tracked record",
            "rollup": "EPSS rises from one mass rescoring",
        },
        "attribution": ATTRIBUTION,
    }


# -- Pulse --------------------------------------------------------------------------


def _absolute(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    for k, v in row.items():
        if isinstance(v, str) and v.startswith("/") and k in ("url", "page", "json", "csv"):
            out[k] = SITE + v
    return out


async def exploited_now(
    store: Store,
    window_days: int = 30,
    vendor: str | None = None,
    min_label: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    if window_days not in (30, 90, 180):
        raise InputError("window_days must be 30, 90 or 180.")
    limit = _clamp(limit, 1, 500)
    ml = _parse_label(min_label, "min_label")
    metric = await store.pulse_metric(f"exploited_{window_days}d")
    now = store.clock()
    needle = _squash(vendor) if vendor else ""
    rows = []
    for row in metric.rows:
        if needle:
            hay = _squash(" ".join(str(row.get(k) or "") for k in ("vendor", "product", "affected")))
            if needle not in hay:
                continue
        if ml and _label_rank(row.get("label")) < ml:
            continue
        rows.append(_absolute(row))
    return _metric_result(metric, now, rows, limit)


def _metric_result(metric: Any, now: float, rows: list[dict[str, Any]], limit: int) -> dict[str, Any]:
    extra = metric.extra
    result = {
        "data": metric.describe(now),
        "metric": extra.get("id"),
        "title": extra.get("title"),
        "summary": extra.get("summary"),
        "method": extra.get("method"),
        "columns": extra.get("columns"),
        "notes": extra.get("notes"),
        "page": f"{SITE}/pulse/",
        "rows_total": len(rows),
        "rows": rows[:limit],
        "attribution": ATTRIBUTION,
    }
    if len(rows) > limit:
        result["truncated"] = f"Showing {limit} of {len(rows)} rows; raise limit to see more."
    return result


async def pulse_metric(store: Store, metric: str | None = None, limit: int = 50) -> dict[str, Any]:
    limit = _clamp(limit, 1, 500)
    index = await store.pulse_index()
    now = store.clock()
    if not metric:
        return {
            "data": index.describe(now),
            "metrics": [{k: m.get(k) for k in ("id", "title", "summary")} for m in index.rows],
            "page": f"{SITE}/pulse/",
            "attribution": ATTRIBUTION,
        }
    try:
        snap = await store.pulse_metric(metric)
    except KeyError:
        raise InputError(
            f"No Pulse metric {metric!r}. Known: {', '.join(m.get('id', '') for m in index.rows)}."
        ) from None
    return _metric_result(snap, now, [_absolute(r) for r in snap.rows], limit)
