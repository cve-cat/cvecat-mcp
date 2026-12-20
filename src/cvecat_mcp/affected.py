"""Reading cve.cat's affected-products index (/v1/affected.json).

Two jobs: find which signalled records name a product or package, and say
whether a given version is in the ranges a record's sources state. Rules
follow the published schema (https://cve.cat/v1/schema/affected.json):

- Inside one entry: an `unaffected` match wins; otherwise a match in
  `ranges` or `exact_versions` means affected; otherwise `default_status`
  decides, and a null default means unknown.
- Several entries of one record for the same product combine by union: a
  version is affected if any entry says it is.
- Nothing is guessed: a version that cannot be ordered, or text that could
  not be parsed, gives "unknown".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import unquote

from .versions import at_most, compare, in_branch

# Per-record statuses, strongest first. Combining entries keeps the first.
STATUSES = [
    "affected",
    "unknown",
    "versions_not_stated",
    "not_in_listed_ranges",
    "unaffected_per_source",
]
NO_VERSION = "version_not_given"
STATUS_MEANING = {
    "affected": "the version is in a range or list of affected versions a source states",
    "unknown": "the version could not be compared with the stated ranges, or the source's version text could not "
    "be read (see ranges); check by hand",
    "versions_not_stated": "a source lists the product but states no versions",
    "not_in_listed_ranges": "the version is not in the affected ranges cve.cat lists; the source does not say "
    "other versions are unaffected, so this is not a statement that the version is safe",
    "unaffected_per_source": "a source states this version is not affected",
    NO_VERSION: "no version was given, so none was compared",
}
DISTRO_CAVEAT = "upstream ranges: distro backports not considered"
_PLACEHOLDER = {"", "na", "unspecified", "unknown", "all", "none"}

# Distro package names for the Linux kernel, which CVE records call
# vendor "Linux", product "Linux". Matches through this table are labelled.
_KERNEL_PACKAGE = re.compile(
    r"^(?:kernel(?:-(?:core|modules|default|rt|uek|lt|ml|64k))?|linux-image-.+|linux-kernel|linuxkernel|linux-(?:lts|zen|hardened))$",
    re.IGNORECASE,
)


# Distro subpackage suffixes, stripped only when the caller asks
# (strip_suffixes): openssh-server and openssh-clients to openssh,
# openssl-libs to openssl. Matches through this are labelled.
_SUBPACKAGE_SUFFIX = re.compile(
    r"[-_.](?:server|servers|client|clients|libs|lib|common|core|devel|dev|utils|tools|bin|data|daemon|runtime)$",
    re.IGNORECASE,
)


def strip_subpackage_suffix(name: Any) -> str | None:
    """openssh-server to openssh; None when the name has no such suffix.

    Strips up to two suffixes (openssh-server-common), and never down to
    a placeholder or a name shorter than two characters."""
    text = str(name or "").strip()
    out = text
    for _ in range(2):
        cut = _SUBPACKAGE_SUFFIX.sub("", out)
        if cut == out:
            break
        out = cut
    if out == text or len(squash(out)) < 2 or squash(out) in _PLACEHOLDER:
        return None
    return out


def squash(text: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


# -- package URLs ---------------------------------------------------------------------------

PURL_ECOSYSTEM = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "golang": "Go",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "composer": "Packagist",
    "hex": "Hex",
    "pub": "Pub",
}
DISTRO_PURL_TYPES = {"rpm", "deb", "apk", "alpm"}


@dataclass(frozen=True)
class Purl:
    type: str
    namespace: str | None
    name: str
    version: str | None

    @property
    def key(self) -> str:
        name = self.name.lower()
        if self.type == "pypi":
            name = re.sub(r"[-_.]+", "-", name)
        ns = (self.namespace or "").lower()
        return f"{self.type}/{ns}/{name}"


def parse_purl(text: Any) -> Purl | None:
    if not isinstance(text, str) or not text.lower().startswith("pkg:"):
        return None
    body = text[4:].lstrip("/")
    body = body.split("#", 1)[0].split("?", 1)[0]
    version = None
    if "@" in body:
        body, version = body.rsplit("@", 1)
        version = unquote(version) or None
    parts = [unquote(p) for p in body.split("/") if p]
    if len(parts) < 2:
        return None
    ptype = parts[0].lower()
    name = parts[-1]
    namespace = "/".join(parts[1:-1]) or None
    return Purl(type=ptype, namespace=namespace, name=name, version=version)


# -- rendering ---------------------------------------------------------------------------------


def _range_text(r: dict[str, Any]) -> str:
    bits = []
    intro = r.get("introduced")
    if intro and intro != "0":
        bits.append(f">= {intro}")
    if r.get("fixed"):
        bits.append(f"< {r['fixed']}")
    elif r.get("last_affected"):
        bits.append(f"<= {r['last_affected']}")
    elif r.get("limit"):
        bits.append(f"< {r['limit']}")
    return ", ".join(bits) or "all versions"


def _unaffected_text(u: dict[str, Any]) -> str:
    if u.get("version"):
        return f"unaffected: {u['version']}"
    bits = []
    if u.get("from"):
        bits.append(f">= {u['from']}")
    if u.get("before"):
        bits.append(f"< {u['before']}")
    elif u.get("through"):
        bits.append(f"<= {u['through']}")
    return "unaffected: " + (", ".join(bits) or "all versions")


def describe_entry(e: dict[str, Any], max_items: int = 30) -> list[str]:
    """The entry's versions as short readable strings."""
    out = [_range_text(r) for r in e.get("ranges") or [] if isinstance(r, dict)]
    exact = [v for v in e.get("exact_versions") or [] if isinstance(v, str)]
    if exact:
        shown = ", ".join(exact[:10])
        out.append(f"= {shown}" + (f" (+{len(exact) - 10} more)" if len(exact) > 10 else ""))
    out += [_unaffected_text(u) for u in e.get("unaffected") or [] if isinstance(u, dict)]
    out += [f"not machine-readable: {t}" for t in e.get("raw") or [] if isinstance(t, str)]
    if e.get("default_status") in ("affected", "unaffected"):
        out.append(f"other versions: {e['default_status']}")
    return out[:max_items]


def public_entry(e: dict[str, Any]) -> dict[str, Any]:
    """An entry trimmed for output."""
    out = {k: e.get(k) for k in ("vendor", "product", "ecosystem", "package", "purl") if e.get(k)}
    out["source"] = e.get("source")
    out["versions"] = describe_entry(e)
    if e.get("parse_ok") is False:
        out["parse_ok"] = False
    return out


# -- evaluating one version ----------------------------------------------------------------------


@dataclass
class Verdict:
    status: str
    fixed_in: str | None = None
    fix_note: str | None = None


def _in_range(r: dict[str, Any], v: str) -> bool | None:
    scheme = r.get("scheme")
    intro = r.get("introduced")
    if intro and intro != "0":
        c = compare(scheme, v, intro)
        if c is None:
            return None
        if c < 0:
            return False
    if r.get("fixed") or r.get("limit"):
        c = compare(scheme, v, r.get("fixed") or r.get("limit"))
        return None if c is None else c < 0
    if r.get("last_affected"):
        return at_most(scheme, v, r["last_affected"])
    return True


def _in_unaffected(u: dict[str, Any], v: str) -> bool | None:
    scheme = u.get("scheme")
    if u.get("version"):
        c = compare(scheme, v, u["version"])
        return None if c is None else c == 0
    if u.get("from"):
        c = compare(scheme, v, u["from"])
        if c is None:
            return None
        if c < 0:
            return False
    if u.get("before"):
        c = compare(scheme, v, u["before"])
        return None if c is None else c < 0
    if u.get("through"):
        return at_most(scheme, v, u["through"])
    return True


def _branch_fix(e: dict[str, Any], v: str) -> Verdict:
    """For an entry affected by default: the first unaffected version above v."""
    best: tuple[str, bool] | None = None
    for u in e.get("unaffected") or []:
        if not isinstance(u, dict):
            continue
        start = u.get("from") or u.get("version")
        if not start or compare(u.get("scheme"), start, v) != 1:
            continue
        on_branch = in_branch(v, u.get("through") or "")
        if best is None or (on_branch and not best[1]):
            best = (start, on_branch)
        elif on_branch == best[1] and compare(u.get("scheme"), start, best[0]) == -1:
            best = (start, on_branch)
    if best is None:
        return Verdict("affected", None, "no fixed version stated")
    if best[1]:
        return Verdict("affected", best[0], "first unaffected version on this branch")
    # No fix stated for this version's branch: name the next unaffected
    # version in the note only, since it may be on another branch.
    return Verdict("affected", None, f"no fix stated for this branch; the next version stated unaffected is {best[0]}")


def evaluate_entry(e: dict[str, Any], version: str | None) -> Verdict:
    ranges = [r for r in e.get("ranges") or [] if isinstance(r, dict)]
    exact = [x for x in e.get("exact_versions") or [] if isinstance(x, str)]
    unaffected = [u for u in e.get("unaffected") or [] if isinstance(u, dict)]
    raw = [t for t in e.get("raw") or [] if isinstance(t, str)]
    if not (ranges or exact or unaffected or raw):
        return Verdict("versions_not_stated")
    if not version:
        return Verdict(NO_VERSION)

    unsure = False
    for u in unaffected:
        hit = _in_unaffected(u, version)
        if hit:
            return Verdict("unaffected_per_source")
        if hit is None:
            unsure = True
    for r in ranges:
        hit = _in_range(r, version)
        if hit and not unsure:
            if r.get("fixed"):
                return Verdict("affected", r["fixed"], "fixed version stated by the source")
            if r.get("last_affected"):
                return Verdict("affected", None, f"last affected version stated: {r['last_affected']}")
            if r.get("limit"):
                return Verdict("affected", r["limit"], "range limit stated by the source")
            return _branch_fix(e, version)
        if hit is None or hit:
            unsure = True
    for x in exact:
        c = compare("generic", version, x)
        if c == 0 and not unsure:
            if unaffected:
                return _branch_fix(e, version)
            return Verdict("affected", None, "listed as an affected version")
    if unsure or raw:
        return Verdict("unknown")
    default = e.get("default_status")
    if default == "affected":
        return _branch_fix(e, version)
    if default == "unaffected":
        return Verdict("unaffected_per_source")
    return Verdict("not_in_listed_ranges")


def combine(verdicts: Iterable[Verdict]) -> Verdict:
    """Union over a record's entries for one product: the strongest status wins."""
    order = {s: i for i, s in enumerate(STATUSES)}
    order[NO_VERSION] = order["unknown"]
    best: Verdict | None = None
    for v in verdicts:
        if best is None or order[v.status] < order[best.status]:
            best = v
        elif v.status == "affected" == best.status and best.fixed_in is None and v.fixed_in:
            best = v
    return best or Verdict("versions_not_stated")


# -- the index --------------------------------------------------------------------------------------


@dataclass
class Match:
    record_id: str
    entries: list[dict[str, Any]]
    via: str


@dataclass
class AffectedIndex:
    by_id: dict[str, dict[str, Any]]
    names: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    purls: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    vendors: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    product_counts: dict[tuple[str, str], int] = field(default_factory=dict)

    @classmethod
    def build(cls, records: list[dict[str, Any]]) -> "AffectedIndex":
        idx = cls(by_id={})
        for rec in records:
            rid = rec.get("id")
            if not isinstance(rid, str):
                continue
            idx.by_id[rid] = rec
            for n, e in enumerate(rec.get("affected") or []):
                if not isinstance(e, dict):
                    continue
                names = [n for n in (e.get("product"), e.get("package")) if squash(n) not in _PLACEHOLDER]
                # Maven "group:artifact" and scoped "group/name": the short name too.
                names += [str(n).replace(":", "/").rsplit("/", 1)[-1] for n in names if ":" in n or "/" in n]
                keys = {squash(n) for n in names} - _PLACEHOLDER
                for k in keys:
                    idx.names.setdefault(k, []).append((rid, n))
                p = parse_purl(e.get("purl"))
                if p:
                    idx.purls.setdefault(p.key, []).append((rid, n))
                for k in {squash(e.get("vendor")), squash(e.get("vendor_slug"))} - _PLACEHOLDER:
                    idx.vendors.setdefault(k, []).append((rid, n))
                if squash(e.get("product")) not in _PLACEHOLDER:
                    pk = (str(e.get("vendor") or ""), str(e.get("product")))
                    idx.product_counts[pk] = idx.product_counts.get(pk, 0) + 1
        return idx

    def entry(self, rid: str, n: int) -> dict[str, Any]:
        return self.by_id[rid]["affected"][n]

    def _group(self, hits: Iterable[tuple[str, int]], via: str, keep=lambda e: True) -> dict[str, Match]:
        out: dict[str, Match] = {}
        for rid, n in hits:
            e = self.entry(rid, n)
            if not keep(e):
                continue
            m = out.setdefault(rid, Match(rid, [], via))
            if e not in m.entries:
                m.entries.append(e)
        return out

    def find(
        self,
        name: str | None = None,
        vendor: str | None = None,
        purl: Purl | None = None,
        ecosystem: str | None = None,
        strip_suffixes: bool = False,
    ) -> dict[str, Match]:
        """Records naming this product: by purl, else by exact (squashed) name.

        With strip_suffixes, also by the name with a distro subpackage suffix
        removed (openssh-server to openssh), labelled as such."""
        want_vendor = squash(vendor)

        def vendor_ok(e: dict[str, Any]) -> bool:
            if not want_vendor:
                return True
            have = squash(e.get("vendor"))
            return bool(have) and (want_vendor == have or want_vendor in have or want_vendor == squash(e.get("vendor_slug")))

        eco = (ecosystem or (PURL_ECOSYSTEM.get(purl.type) if purl else None) or "").lower()

        def eco_ok(e: dict[str, Any]) -> bool:
            have = str(e.get("ecosystem") or "")
            # cvelist entries carry a collection URL or nothing: no ecosystem to compare.
            if not eco or not have or "://" in have:
                return True
            return have.split(":")[0].lower() == eco

        found: dict[str, Match] = {}
        if purl:
            found.update(self._group(self.purls.get(purl.key, []), "purl", vendor_ok))
        names = []
        if purl:
            names = [purl.name] + ([f"{purl.namespace}/{purl.name}"] if purl.namespace else [])
        if name:
            names += [name]
            if ":" in name:
                names.append(name.rsplit(":", 1)[-1])
            if "/" in name:
                names.append(name.rsplit("/", 1)[-1])
        lookups = [(nm, "name") for nm in names]
        if strip_suffixes:
            exact = {squash(nm) for nm in names}
            for nm in names:
                cut = strip_subpackage_suffix(nm)
                if cut and squash(cut) not in exact:
                    lookups.append((cut, f"name after suffix strip ({nm} to {cut})"))
        for nm, via in lookups:
            key = squash(nm)
            if key in _PLACEHOLDER:
                continue
            for rid, m in self._group(self.names.get(key, []), via, lambda e: vendor_ok(e) and eco_ok(e)).items():
                have = found.setdefault(rid, m)
                if have is not m:
                    have.entries += [e for e in m.entries if e not in have.entries]
        if any(_KERNEL_PACKAGE.match(n or "") for n in names):
            # Distro kernel packages are the Linux kernel, which its CNA lists
            # as vendor "Linux", product "Linux".
            kernel = self._group(
                self.names.get("linux", []),
                "name alias (kernel package to the Linux kernel)",
                lambda e: "linux" in squash(e.get("vendor")) and squash(e.get("product")) == "linux",
            )
            for rid, m in kernel.items():
                found.setdefault(rid, m)
        if not found and not names and want_vendor:
            hits = list(self.vendors.get(want_vendor, []))
            if not hits:
                for k, v in self.vendors.items():
                    if want_vendor in k:
                        hits += v
            found.update(self._group(hits, "vendor"))
        return found

    def candidates(self, name: str | None, vendor: str | None, limit: int = 20) -> list[dict[str, Any]]:
        """Products whose names contain the query (or the reverse): for "did you mean"."""
        q, qv = squash(name), squash(vendor)
        out = []
        for (v, p), n in self.product_counts.items():
            sp, sv = squash(p), squash(v)
            if q and not (q in sp or (len(sp) >= 4 and sp in q)):
                continue
            if qv and qv not in sv:
                continue
            out.append({"vendor": v or None, "product": p, "entries": n})
        out.sort(key=lambda c: -c["entries"])
        return out[:limit]
