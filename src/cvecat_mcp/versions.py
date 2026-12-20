"""Version comparison for the schemes cve.cat's affected index names.

`compare(scheme, a, b)` returns -1, 0 or 1, or None when the two versions
cannot be ordered with confidence. None is an answer, not an error: callers
report "unknown" rather than guess. Unknown schemes fall back to `generic`.

Schemes (from https://cve.cat/v1/schema/affected.json): semver, pep440,
npm, maven, go, gem, nuget, composer, rpm, dpkg, apk, generic.
"""

from __future__ import annotations

import re
from typing import Callable

try:  # pep440; packaging is a dependency, but stay usable without it
    from packaging.version import InvalidVersion, Version
except ImportError:  # pragma: no cover
    Version = None  # type: ignore[assignment,misc]
    InvalidVersion = Exception  # type: ignore[assignment,misc]


def _cmp(x: object, y: object) -> int:
    return (x > y) - (x < y)  # type: ignore[operator]


def _strip_v(v: str) -> str:
    v = v.strip()
    if len(v) > 1 and v[0] in "vV" and v[1].isdigit():
        return v[1:]
    return v


# -- generic -----------------------------------------------------------------------

_NUM_PREFIX = re.compile(r"^(\d+)(.*)$")


def _generic(a: str, b: str) -> int | None:
    """Dot-separated parts, numerically where both are numbers.

    A part with a numeric prefix and a suffix ("20p2", "3-rc1") orders by
    the prefix only when the prefixes differ; with equal prefixes the order
    depends on what the suffix means, so the answer is unknown. Missing
    trailing parts count as 0 ("5.4" == "5.4.0").
    """
    a, b = _strip_v(a), _strip_v(b)
    if not a or not b:
        return None
    if a == b:
        return 0
    pa, pb = a.split("."), b.split(".")
    for i in range(max(len(pa), len(pb))):
        x = pa[i] if i < len(pa) else "0"
        y = pb[i] if i < len(pb) else "0"
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            c = _cmp(int(x), int(y))
            if c:
                return c
            continue
        mx, my = _NUM_PREFIX.match(x), _NUM_PREFIX.match(y)
        if mx and my and int(mx.group(1)) != int(my.group(1)):
            return _cmp(int(mx.group(1)), int(my.group(1)))
        return None
    return 0


# -- semver and relatives ----------------------------------------------------------

_SEMVER = re.compile(
    r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:-?((?:alpha|beta|rc|pre|preview|dev|a|b)[0-9A-Za-z.-]*|-[0-9A-Za-z.-]+))?"
    r"(?:\+[0-9A-Za-z.-]+)?$",
    re.IGNORECASE,
)


def _semver_key(v: str) -> tuple[tuple[int, ...], list[str] | None] | None:
    m = _SEMVER.match(v.strip())
    if not m:
        return None
    nums = tuple(int(g) if g else 0 for g in m.groups()[:4])
    pre = m.group(5)
    if pre is not None:
        pre = pre.lstrip("-")
        return nums, [p for p in re.split(r"[.-]", pre) if p] or [pre]
    return nums, None


def _pre_cmp(x: list[str] | None, y: list[str] | None) -> int:
    if x is None and y is None:
        return 0
    if x is None:
        return 1  # a release sorts after its pre-releases
    if y is None:
        return -1
    for p, q in zip(x, y):
        if p == q:
            continue
        if p.isdigit() and q.isdigit():
            return _cmp(int(p), int(q))
        if p.isdigit():
            return -1
        if q.isdigit():
            return 1
        return _cmp(p.lower(), q.lower())
    return _cmp(len(x), len(y))


def _semver(a: str, b: str) -> int | None:
    ka, kb = _semver_key(a), _semver_key(b)
    if ka is None or kb is None:
        return _generic(a, b)
    c = _cmp(ka[0], kb[0])
    return c if c else _pre_cmp(ka[1], kb[1])


# -- pep440 ---------------------------------------------------------------------------


def _pep440(a: str, b: str) -> int | None:
    if Version is None:  # pragma: no cover
        return _generic(a, b)
    try:
        return _cmp(Version(a), Version(b))
    except InvalidVersion:
        return None


# -- maven (simple cases only) --------------------------------------------------------

_MAVEN = re.compile(r"^(\d+(?:\.\d+)*)(?:[-.]?([A-Za-z]+)[-.]?(\d*))?$")
_MAVEN_QUAL = {
    "alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4,
    "snapshot": 5, "": 6, "ga": 6, "final": 6, "release": 6, "sp": 7,
}


def _maven(a: str, b: str) -> int | None:
    ma, mb = _MAVEN.match(a.strip()), _MAVEN.match(b.strip())
    if not ma or not mb:
        return None
    na = [int(p) for p in ma.group(1).split(".")]
    nb = [int(p) for p in mb.group(1).split(".")]
    n = max(len(na), len(nb))
    na += [0] * (n - len(na))
    nb += [0] * (n - len(nb))
    c = _cmp(na, nb)
    if c:
        return c
    qa, qb = (ma.group(2) or "").lower(), (mb.group(2) or "").lower()
    if qa not in _MAVEN_QUAL or qb not in _MAVEN_QUAL:
        return 0 if (qa, ma.group(3)) == (qb, mb.group(3)) else None
    c = _cmp(_MAVEN_QUAL[qa], _MAVEN_QUAL[qb])
    if c:
        return c
    return _cmp(int(ma.group(3) or 0), int(mb.group(3) or 0))


# -- RubyGems ----------------------------------------------------------------------------


def _gem(a: str, b: str) -> int | None:
    def segs(v: str) -> list[int | str] | None:
        v = v.strip().lower()
        if not re.fullmatch(r"[0-9a-z.]+", v):
            return None
        out: list[int | str] = [int(s) if s.isdigit() else s for s in re.findall(r"[0-9]+|[a-z]+", v)]
        while out and out[-1] == 0:
            out.pop()
        return out

    sa, sb = segs(a), segs(b)
    if sa is None or sb is None:
        return None
    for i in range(max(len(sa), len(sb))):
        x = sa[i] if i < len(sa) else 0
        y = sb[i] if i < len(sb) else 0
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return _cmp(x, y)
        if isinstance(x, str) and isinstance(y, str):
            return _cmp(x, y)
        return -1 if isinstance(x, str) else 1  # letters mark a pre-release
    return 0


# -- rpm ------------------------------------------------------------------------------------


def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    sa = re.findall(r"~|\^|[0-9]+|[A-Za-z]+", a)
    sb = re.findall(r"~|\^|[0-9]+|[A-Za-z]+", b)
    i = 0
    while True:
        x = sa[i] if i < len(sa) else None
        y = sb[i] if i < len(sb) else None
        i += 1
        if x is None and y is None:
            return 0
        if x == "~" or y == "~":
            if x != y:
                return -1 if x == "~" else 1
            continue
        if x == "^" or y == "^":
            if x is None:
                return -1
            if y is None:
                return 1
            if x != y:
                return -1 if x == "^" else 1
            continue
        if x is None:
            return -1
        if y is None:
            return 1
        if x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        c = _cmp(int(x), int(y)) if x.isdigit() else _cmp(x, y)
        if c:
            return c


def _split_evr(v: str) -> tuple[int, str, str | None] | None:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        if not e.isdigit():
            return None
        epoch = int(e)
    release = None
    if "-" in v:
        v, release = v.rsplit("-", 1)
    return (epoch, v, release) if v else None


def _rpm(a: str, b: str) -> int | None:
    ea, eb = _split_evr(a), _split_evr(b)
    if ea is None or eb is None:
        return None
    c = _cmp(ea[0], eb[0]) or _rpmvercmp(ea[1], eb[1])
    if c or ea[2] is None or eb[2] is None:
        return c
    return _rpmvercmp(ea[2], eb[2])


# -- dpkg -------------------------------------------------------------------------------------


def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if not c:
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) else 0
            bc = _dpkg_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return _cmp(ac, bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = _cmp(a[i], b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _dpkg(a: str, b: str) -> int | None:
    ea, eb = _split_evr(a), _split_evr(b)
    if ea is None or eb is None:
        return None
    c = _cmp(ea[0], eb[0]) or _verrevcmp(ea[1], eb[1])
    if c:
        return c
    return _verrevcmp(ea[2] or "0", eb[2] or "0")


_SCHEMES: dict[str, Callable[[str, str], int | None]] = {
    "generic": _generic,
    "semver": _semver,
    "npm": _semver,
    "go": _semver,
    "nuget": _semver,
    "composer": _semver,
    "pep440": _pep440,
    "maven": _maven,
    "gem": _gem,
    "rpm": _rpm,
    "dpkg": _dpkg,
    "apk": _generic,
}


def compare(scheme: str | None, a: str, b: str) -> int | None:
    """-1, 0 or 1 when a is below, equal to or above b; None when unknown."""
    if not isinstance(a, str) or not isinstance(b, str) or not a.strip() or not b.strip():
        return None
    if a.strip() == b.strip():
        return 0
    fn = _SCHEMES.get(scheme or "generic", _generic)
    try:
        return fn(a, b)
    except (ValueError, IndexError):
        return None


def at_most(scheme: str | None, version: str, bound: str) -> bool | None:
    """version <= bound, where bound may end in ".*" (the rest of that branch)."""
    if bound.strip() == "*":
        return True
    if bound.endswith(".*"):
        prefix = bound[:-2]
        v = _strip_v(version)
        if v == prefix or v.startswith(prefix + "."):
            return True
        c = compare(scheme, version, prefix)
        return None if c is None else c < 0
    c = compare(scheme, version, bound)
    return None if c is None else c <= 0


def in_branch(version: str, bound: str) -> bool:
    """True when bound is "X.*" and version is on branch X."""
    if not bound.endswith(".*"):
        return False
    prefix = bound[:-2]
    v = _strip_v(version)
    return v == prefix or v.startswith(prefix + ".")
