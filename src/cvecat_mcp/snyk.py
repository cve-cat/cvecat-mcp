"""Read Snyk CLI JSON output (`snyk test --json`, `snyk container test --json`).

One project gives an object, `--all-projects` a list of them. Only the IDs
Snyk lists in each finding's `identifiers` (and the finding's own `id`, when
it is a CVE or GHSA ID) count: IDs mentioned in description text do not.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .ids import is_cve_or_ghsa, normalize


@dataclass
class Finding:
    id: str
    package: str | None = None
    version: str | None = None
    fixed_in: list[str] = field(default_factory=list)
    upgrade_to: str | None = None
    project: str | None = None
    scanner_id: str | None = None
    scanner_severity: str | None = None
    paths: int = 0
    # Where the package comes from, for matching it to cve.cat's affected index.
    purl: str | None = None
    ecosystem: str | None = None
    distro: str | None = None  # "rpm", "dpkg" or "apk": upstream ranges may not apply
    matched_via: str | None = None


@dataclass
class SnykResult:
    findings: list[Finding]
    projects: int
    without_cve_or_ghsa: list[str]
    errors: list[str]


def _is_project(doc: Any) -> bool:
    if not isinstance(doc, dict) or doc.get("bomFormat"):
        return False
    vulns = doc.get("vulnerabilities")
    if not isinstance(vulns, list):
        # A project with no findings, or a failed run.
        return "packageManager" in doc or ("ok" in doc and ("error" in doc or "dependencyCount" in doc))
    if "packageManager" in doc or "projectName" in doc:
        return True
    return any(
        isinstance(v, dict)
        and ("packageName" in v or "identifiers" in v or str(v.get("id", "")).startswith("SNYK-"))
        for v in vulns
    )


def looks_like_snyk(data: Any) -> bool:
    if isinstance(data, list):
        return bool(data) and all(_is_project(d) for d in data if isinstance(d, dict)) and any(
            isinstance(d, dict) for d in data
        )
    return _is_project(data)


# Snyk packageManager to OSV ecosystem, or to a distro package format.
_ECOSYSTEM = {
    "npm": "npm", "yarn": "npm", "pnpm": "npm",
    "pip": "PyPI", "poetry": "PyPI", "pipenv": "PyPI",
    "maven": "Maven", "gradle": "Maven", "sbt": "Maven",
    "gomodules": "Go", "golangdep": "Go", "govendor": "Go",
    "rubygems": "RubyGems", "nuget": "NuGet", "paket": "NuGet",
    "composer": "Packagist", "cargo": "crates.io", "hex": "Hex", "pub": "Pub",
}
_DISTRO = {"rpm": "rpm", "deb": "dpkg", "apk": "apk"}


def _strs(value: Any) -> list[str]:
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def parse(data: Any) -> SnykResult:
    docs = data if isinstance(data, list) else [data]
    grouped: dict[tuple[str, str | None, str | None, str | None], Finding] = {}
    path_sets: dict[tuple[str, str | None, str | None, str | None], set[tuple[str, ...]]] = {}
    without: dict[str, None] = {}
    errors: list[str] = []
    projects = 0

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        projects += 1
        project = doc.get("projectName") or doc.get("displayTargetFile") or doc.get("path")
        project = project if isinstance(project, str) else None
        manager = str(doc.get("packageManager") or "").lower()
        ecosystem = _ECOSYSTEM.get(manager)
        distro = _DISTRO.get(manager)
        if doc.get("ok") is False and isinstance(doc.get("error"), str):
            errors.append(f"{project or 'a project'}: {doc['error'][:200]}")
        for vuln in doc.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            ident = vuln.get("identifiers") if isinstance(vuln.get("identifiers"), dict) else {}
            candidates = _strs(ident.get("CVE")) + _strs(ident.get("GHSA"))
            if isinstance(vuln.get("id"), str):
                candidates.append(vuln["id"])
            ids = []
            for c in candidates:
                n = normalize(c)
                if n and is_cve_or_ghsa(n) and n not in ids:
                    ids.append(n)
            snyk_id = vuln.get("id") if isinstance(vuln.get("id"), str) else None
            if not ids:
                if snyk_id:
                    without.setdefault(snyk_id, None)
                continue
            package = vuln.get("packageName") or vuln.get("moduleName") or vuln.get("name")
            package = package if isinstance(package, str) else None
            version = vuln.get("version") if isinstance(vuln.get("version"), str) else None
            upgrade = vuln.get("upgradePath")
            upgrade_to = None
            if isinstance(upgrade, list) and len(upgrade) > 1 and isinstance(upgrade[1], str):
                upgrade_to = upgrade[1]
            chain = tuple(_strs(vuln.get("from")))
            for vid in ids:
                key = (vid, package, version, project)
                f = grouped.get(key)
                if f is None:
                    f = grouped[key] = Finding(
                        id=vid,
                        package=package,
                        version=version,
                        project=project,
                        scanner_id=snyk_id,
                        scanner_severity=vuln.get("severity") if isinstance(vuln.get("severity"), str) else None,
                        ecosystem=ecosystem,
                        distro=distro,
                    )
                    path_sets[key] = set()
                for v in _strs(vuln.get("fixedIn")):
                    if v not in f.fixed_in:
                        f.fixed_in.append(v)
                if upgrade_to and not f.upgrade_to:
                    f.upgrade_to = upgrade_to
                path_sets[key].add(chain)

    for key, f in grouped.items():
        f.paths = len(path_sets[key])
    return SnykResult(
        findings=list(grouped.values()),
        projects=projects,
        without_cve_or_ghsa=list(without),
        errors=errors,
    )
