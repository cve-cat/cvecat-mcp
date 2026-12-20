"""Readers for scanner output, SBOMs and package lists.

Each reader turns a file into findings (an ID the scanner reported, with its
package) and components (a package and version, to match against cve.cat's
affected index). Formats:

- Snyk CLI JSON (see snyk.py);
- CycloneDX JSON: `vulnerabilities[]` (findings) and `components[]`;
- SPDX JSON: `packages[]`;
- Grype JSON (`grype -o json`), Trivy JSON (`trivy ... -f json`) and
  OSV-Scanner JSON (`osv-scanner --format json`): findings;
- `rpm -qa`, `dpkg -l` and `dpkg-query -W` text: components.

Only CVE and GHSA IDs count as findings, as in the Snyk reader.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from . import snyk
from .affected import DISTRO_PURL_TYPES, PURL_ECOSYSTEM, parse_purl
from .ids import is_cve_or_ghsa, normalize
from .snyk import Finding


@dataclass
class Component:
    name: str
    version: str | None
    purl: str | None = None
    ecosystem: str | None = None
    distro: str | None = None
    project: str | None = None


@dataclass
class Parsed:
    kind: str
    findings: list[Finding] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    without_cve_or_ghsa: int = 0


def _ids(*values: Any) -> list[str]:
    out: list[str] = []
    for v in values:
        for item in v if isinstance(v, list) else [v]:
            if isinstance(item, str):
                n = normalize(item)
                if n and is_cve_or_ghsa(n) and n not in out:
                    out.append(n)
    return out


def _s(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _origin(purl: str | None) -> tuple[str | None, str | None]:
    p = parse_purl(purl)
    if p is None:
        return None, None
    distro = {"rpm": "rpm", "deb": "dpkg", "apk": "apk", "alpm": "alpm"}.get(p.type)
    return PURL_ECOSYSTEM.get(p.type), distro


# -- CycloneDX ----------------------------------------------------------------------


def _cyclonedx(doc: dict[str, Any]) -> Parsed:
    out = Parsed(kind="CycloneDX JSON")
    by_ref: dict[str, Component] = {}

    def walk(items: Any) -> None:
        for c in items or []:
            if not isinstance(c, dict):
                continue
            name = _s(c.get("name"))
            if name:
                eco, distro = _origin(_s(c.get("purl")))
                comp = Component(name=name, version=_s(c.get("version")), purl=_s(c.get("purl")),
                                 ecosystem=eco, distro=distro)
                out.components.append(comp)
                if _s(c.get("bom-ref")):
                    by_ref[c["bom-ref"]] = comp
            walk(c.get("components"))

    walk(doc.get("components"))
    for v in doc.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        refs = [r.get("id") for r in v.get("references") or [] if isinstance(r, dict)]
        ids = _ids(v.get("id"), refs)
        if not ids:
            out.without_cve_or_ghsa += 1
            continue
        targets = [by_ref.get(a.get("ref")) for a in v.get("affects") or [] if isinstance(a, dict)]
        targets = [t for t in targets if t] or [None]
        for vid in ids:
            for t in targets:
                out.findings.append(
                    Finding(id=vid, package=t.name if t else None, version=t.version if t else None,
                            purl=t.purl if t else None, ecosystem=t.ecosystem if t else None,
                            distro=t.distro if t else None)
                )
    return out


# -- SPDX ------------------------------------------------------------------------------


def _spdx(doc: dict[str, Any]) -> Parsed:
    out = Parsed(kind="SPDX JSON")
    described = set(doc.get("documentDescribes") or [])
    for p in doc.get("packages") or []:
        if not isinstance(p, dict) or not _s(p.get("name")):
            continue
        purl = None
        for ref in p.get("externalRefs") or []:
            if isinstance(ref, dict) and str(ref.get("referenceType", "")).lower() == "purl":
                purl = _s(ref.get("referenceLocator"))
                break
        version = _s(p.get("versionInfo"))
        if p.get("SPDXID") in described and not purl:
            continue  # the document's own subject, not a dependency
        eco, distro = _origin(purl)
        out.components.append(Component(name=p["name"], version=version, purl=purl, ecosystem=eco, distro=distro))
    return out


# -- Grype, Trivy, OSV-Scanner ------------------------------------------------------


def _grype(doc: dict[str, Any]) -> Parsed:
    out = Parsed(kind="Grype JSON")
    for m in doc.get("matches") or []:
        if not isinstance(m, dict):
            continue
        vuln = m.get("vulnerability") if isinstance(m.get("vulnerability"), dict) else {}
        related = [r.get("id") for r in m.get("relatedVulnerabilities") or [] if isinstance(r, dict)]
        ids = _ids(vuln.get("id"), related)
        if not ids:
            out.without_cve_or_ghsa += 1
            continue
        art = m.get("artifact") if isinstance(m.get("artifact"), dict) else {}
        purl = _s(art.get("purl"))
        eco, distro = _origin(purl)
        fix = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
        fixed = [v for v in fix.get("versions") or [] if isinstance(v, str)]
        for vid in ids:
            out.findings.append(
                Finding(id=vid, package=_s(art.get("name")), version=_s(art.get("version")), fixed_in=list(fixed),
                        scanner_id=_s(vuln.get("id")), scanner_severity=_s(vuln.get("severity")),
                        purl=purl, ecosystem=eco, distro=distro)
            )
    return out


def _trivy(doc: dict[str, Any]) -> Parsed:
    out = Parsed(kind="Trivy JSON")
    for res in doc.get("Results") or []:
        if not isinstance(res, dict):
            continue
        target = _s(res.get("Target"))
        for v in res.get("Vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            ids = _ids(v.get("VulnerabilityID"), v.get("VendorIDs"))
            if not ids:
                out.without_cve_or_ghsa += 1
                continue
            ident = v.get("PkgIdentifier") if isinstance(v.get("PkgIdentifier"), dict) else {}
            purl = _s(ident.get("PURL"))
            eco, distro = _origin(purl)
            fixed = [f.strip() for f in str(v.get("FixedVersion") or "").split(",") if f.strip()]
            for vid in ids:
                out.findings.append(
                    Finding(id=vid, package=_s(v.get("PkgName")), version=_s(v.get("InstalledVersion")),
                            fixed_in=fixed, project=target, scanner_id=_s(v.get("VulnerabilityID")),
                            scanner_severity=_s(v.get("Severity")), purl=purl, ecosystem=eco, distro=distro)
                )
    return out


def _osv_scanner(doc: dict[str, Any]) -> Parsed:
    out = Parsed(kind="OSV-Scanner JSON")
    for res in doc.get("results") or []:
        if not isinstance(res, dict):
            continue
        src = res.get("source") if isinstance(res.get("source"), dict) else {}
        project = _s(src.get("path"))
        for pkg in res.get("packages") or []:
            if not isinstance(pkg, dict):
                continue
            info = pkg.get("package") if isinstance(pkg.get("package"), dict) else {}
            eco = _s(info.get("ecosystem"))
            for v in pkg.get("vulnerabilities") or []:
                if not isinstance(v, dict):
                    continue
                ids = _ids(v.get("id"), v.get("aliases"))
                if not ids:
                    out.without_cve_or_ghsa += 1
                    continue
                for vid in ids:
                    out.findings.append(
                        Finding(id=vid, package=_s(info.get("name")), version=_s(info.get("version")),
                                project=project, scanner_id=_s(v.get("id")), ecosystem=eco)
                    )
    return out


# -- package lists ------------------------------------------------------------------------

_ARCH = r"(?:x86_64|noarch|i[3-6]86|aarch64|ppc64le|ppc64|s390x|armv7hl|armhfp|src|riscv64)"
_RPM_LINE = re.compile(rf"^(?P<name>[A-Za-z0-9_.+-]+?)-(?:(?P<epoch>\d+):)?(?P<ver>[^-\s:]+)-(?P<rel>[^-\s]+)\.{_ARCH}$")
_DPKG_L = re.compile(r"^(?P<state>[a-z][a-zA-Z ])[A-Z ]?\s+(?P<name>\S+)\s+(?P<ver>\S+)\s+(?P<arch>\S+)(?:\s|$)")
_DPKG_W = re.compile(r"^(?P<name>[a-z0-9][a-z0-9+.:-]*)\t(?P<ver>[0-9][A-Za-z0-9.+~:-]*)$")
_DEB_REPACK = re.compile(r"[+~](?:dfsg|ds|repack|nmu)\d*(?:\.\d+)?$")


def deb_upstream(version: str) -> str:
    """The upstream part of a Debian version: no epoch, no revision, no repack suffix."""
    v = version.split(":", 1)[1] if re.match(r"^\d+:", version) else version
    if "-" in v:
        v = v.rsplit("-", 1)[0]
    return _DEB_REPACK.sub("", v)


def _lines(text: str) -> list[str]:
    return [ln.rstrip("\r") for ln in text.splitlines() if ln.strip()]


def _rpm_qa(text: str) -> Parsed | None:
    lines = [ln.strip() for ln in _lines(text)]
    hits = [_RPM_LINE.match(ln) for ln in lines]
    good = [m for m in hits if m]
    if not good or len(good) < 0.8 * len(lines):
        return None
    out = Parsed(kind="rpm -qa list")
    for m in good:
        if m.group("name") == "gpg-pubkey":
            continue
        out.components.append(Component(name=m.group("name"), version=m.group("ver"), distro="rpm"))
    return out


def _dpkg(text: str) -> Parsed | None:
    lines = _lines(text)
    body = [ln for ln in lines if not re.match(r"^(Desired=|\||\+\+\+-|[| ]/ )", ln)]
    listed = [_DPKG_L.match(ln) for ln in body]
    if body and sum(1 for m in listed if m) >= 0.8 * len(body) and any(m and m.group("state") == "ii" for m in listed):
        out = Parsed(kind="dpkg -l list")
        for m in listed:
            if m and m.group("state") == "ii":
                out.components.append(Component(name=m.group("name").split(":", 1)[0],
                                                version=deb_upstream(m.group("ver")), distro="dpkg"))
        return out
    queried = [_DPKG_W.match(ln.strip(" ")) for ln in lines]
    if lines and sum(1 for m in queried if m) >= 0.8 * len(lines):
        out = Parsed(kind="dpkg-query -W list")
        for m in queried:
            if m:
                out.components.append(Component(name=m.group("name").split(":", 1)[0],
                                                version=deb_upstream(m.group("ver")), distro="dpkg"))
        return out
    return None


# -- detection -------------------------------------------------------------------------------


def parse_json(doc: Any) -> Parsed | None:
    """A reader for this JSON document, or None if no format is recognised."""
    if snyk.looks_like_snyk(doc):
        r = snyk.parse(doc)
        out = Parsed(kind=f"Snyk JSON, {r.projects} project(s)", findings=r.findings)
        if r.without_cve_or_ghsa:
            out.without_cve_or_ghsa = len(r.without_cve_or_ghsa)
            out.warnings.append(
                f"{len(r.without_cve_or_ghsa)} Snyk issues have no CVE or GHSA ID, so cve.cat has nothing on them "
                f"(for example {', '.join(r.without_cve_or_ghsa[:5])})."
            )
        out.warnings.extend(f"Snyk reported an error for {e}" for e in r.errors)
        return out
    if not isinstance(doc, dict):
        return None
    if str(doc.get("bomFormat", "")).lower() == "cyclonedx":
        return _cyclonedx(doc)
    if isinstance(doc.get("spdxVersion"), str):
        return _spdx(doc)
    if isinstance(doc.get("matches"), list) and ("descriptor" in doc or "source" in doc):
        return _grype(doc)
    if "SchemaVersion" in doc and isinstance(doc.get("Results"), list):
        return _trivy(doc)
    if isinstance(doc.get("results"), list) and all(
        isinstance(r, dict) and "packages" in r for r in doc["results"]
    ) and doc["results"]:
        return _osv_scanner(doc)
    return None


def parse_text(text: str) -> Parsed | None:
    """A package list (rpm -qa, dpkg -l, dpkg-query -W), or None."""
    return _rpm_qa(text) or _dpkg(text)


__all__ = ["Component", "Parsed", "parse_json", "parse_text", "deb_upstream", "DISTRO_PURL_TYPES"]
