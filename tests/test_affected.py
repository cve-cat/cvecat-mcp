import json

import pytest

from cvecat_mcp.affected import AffectedIndex, combine, evaluate_entry, parse_purl
from cvecat_mcp.inputs import deb_upstream, parse_json, parse_text
from cvecat_mcp.versions import at_most, compare

from conftest import FIXTURES, SITE_DIR


@pytest.mark.parametrize(
    "scheme,a,b,want",
    [
        ("generic", "5.4", "5.4.0", 0),
        ("generic", "1.8.20p2", "1.9.14", -1),
        ("generic", "1.9.15p5", "1.9.14", 1),
        ("generic", "1.9.17", "1.9.17p1", None),  # same prefix, suffix meaning unknown
        ("generic", "12.0(3)T1", "12.0(3)T2", None),
        ("generic", "v2.10", "2.9", 1),
        ("semver", "1.0.0-rc.1", "1.0.0", -1),
        ("semver", "2.0-beta9", "2.14.1", -1),
        ("semver", "5.10.230", "5.4", 1),
        ("npm", "1.2.3", "1.2.3", 0),
        ("pep440", "4.2.3", "4.2.17", -1),
        ("pep440", "1.0rc1", "1.0", -1),
        ("pep440", "not a version", "1.0", None),
        ("maven", "2.0-beta9", "2.0", -1),
        ("maven", "2.14.1", "2.15.0", -1),
        ("maven", "1.0.Final", "1.0", 0),
        ("gem", "1.0.0.beta", "1.0.0", -1),
        ("rpm", "1.0~rc1", "1.0", -1),
        ("rpm", "1.0^git1", "1.0", 1),
        ("rpm", "1:1.0", "2.0", 1),
        ("rpm", "1.0a", "1.0.1", -1),
        ("dpkg", "1.0~rc1", "1.0", -1),
        ("dpkg", "1:0.9", "2.0", 1),
        ("dpkg", "1.0-1", "1.0-2", -1),
        ("dpkg", "1.2.3+dfsg", "1.2.3", 1),
        ("no-such-scheme", "1.2", "1.10", -1),
        ("generic", "", "1.0", None),
    ],
)
def test_compare(scheme, a, b, want):
    assert compare(scheme, a, b) == want


def test_at_most_wildcards():
    assert at_most("semver", "5.10.300", "5.10.*") is True
    assert at_most("semver", "5.11.1", "5.10.*") is False
    assert at_most("semver", "5.9", "5.10.*") is True
    assert at_most("generic", "1.9.17p2", "1.9.17p1") is None


def _records():
    return json.loads((SITE_DIR / "v1" / "affected.json").read_text())["records"]


def _entries(rid):
    return next(r for r in _records() if r["id"] == rid)["affected"]


@pytest.mark.parametrize(
    "version,status,fixed",
    [
        # The kernel CNA's two entries, combined by union (from the live file).
        ("4.9.88", "unaffected_per_source", None),
        ("4.19.90", "affected", "4.20"),
        ("5.10.230", "affected", "5.10.231"),
        ("5.10.231", "unaffected_per_source", None),
        ("6.12.1", "affected", "6.12.2"),
        ("6.13", "unaffected_per_source", None),
        ("5.4", "affected", "5.4.287"),
        ("5.5", "affected", None),  # an end-of-life branch: no fix stated for it
    ],
)
def test_kernel_union(version, status, fixed):
    v = combine(evaluate_entry(e, version) for e in _entries("CVE-2024-0001"))
    assert (v.status, v.fixed_in) == (status, fixed)
    if version == "5.5":
        assert v.fix_note == "no fix stated for this branch; the next version stated unaffected is 5.10.231"


def test_entry_statuses():
    sudo = _entries("CVE-2024-0003")
    assert combine(evaluate_entry(e, "1.8.20p2") for e in sudo).status == "unaffected_per_source"
    assert combine(evaluate_entry(e, "1.9.15") for e in sudo).fixed_in == "1.9.17p1"
    assert combine(evaluate_entry(e, "1.9.17") for e in sudo).status == "unknown"
    widget, agent = _entries("CVE-2024-0002")
    assert evaluate_entry(widget, "12.0(3)T1").status == "affected"
    assert evaluate_entry(widget, "9.17").status == "not_in_listed_ranges"  # default_status null
    assert evaluate_entry(agent, "4.8").status == "unknown"  # parse_ok false, raw only
    stated, placeholder = _entries("CVE-2024-0005")
    assert evaluate_entry(stated, "1.0").status == "versions_not_stated"
    assert evaluate_entry(_entries("CVE-2021-44228")[0], None).status == "version_not_given"


def test_index_find():
    idx = AffectedIndex.build(_records())
    assert set(idx.find(name="sudo")) == {"CVE-2024-0003"}
    assert idx.find(name="kernel-core")["CVE-2024-0001"].via.startswith("name alias")
    assert set(idx.find(name="linux-image-4.9.0-8-amd64")) == {"CVE-2024-0001"}
    log4j = idx.find(purl=parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"))
    assert log4j["CVE-2021-44228"].via == "purl"
    # Exact names only: a substring is not a match, but it is a candidate.
    assert idx.find(name="widget") == {}
    assert {c["product"] for c in idx.candidates("widget", None)} == {"Widget Server", "Widget Agent"}
    # Ecosystem narrows name matches from OSV entries.
    assert idx.find(name="django", ecosystem="npm") == {}
    assert set(idx.find(vendor="acme")) == {"CVE-2024-0002", "CVE-2024-0005"}
    assert idx.find(name="n/a") == {}


def test_purl_parsing():
    p = parse_purl("pkg:npm/%40scope/name@1.0.0?arch=x#sub")
    assert (p.type, p.namespace, p.name, p.version) == ("npm", "@scope", "name", "1.0.0")
    assert parse_purl("pkg:pypi/Zope_Interface").key == "pypi//zope-interface"
    assert parse_purl("not a purl") is None


# -- input readers ------------------------------------------------------------------


def _json(name):
    return parse_json(json.loads((FIXTURES / name).read_text()))


def test_cyclonedx():
    r = _json("cyclonedx.json")
    assert r.kind == "CycloneDX JSON"
    assert [c.name for c in r.components] == ["Django", "log4j-core", "examplelib", "unrelated", "sudo"]
    assert r.components[-1].distro == "dpkg"
    assert [(f.id, f.package) for f in r.findings] == [
        ("CVE-2024-0004", "Django"),
        ("GHSA-xgmw-vgg5-rr4v", "examplelib"),
    ]
    assert r.without_cve_or_ghsa == 1  # INTERNAL-1; the SNYK one has a GHSA reference


def test_spdx_grype_trivy_osv():
    spdx = _json("spdx.json")
    assert [(c.name, c.version, c.ecosystem) for c in spdx.components] == [
        ("django", "5.0.9", "PyPI"),
        ("examplelib", "1.0.0", None),
    ]
    grype = _json("grype.json")
    assert [f.id for f in grype.findings] == ["GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"]
    assert grype.findings[0].fixed_in == ["2.15.0"] and grype.without_cve_or_ghsa == 1
    trivy = _json("trivy.json")
    assert [(f.id, f.distro, f.project) for f in trivy.findings] == [
        ("CVE-2024-0003", "dpkg", "example (debian 12)"),
        ("CVE-2024-0004", None, "app/requirements.txt"),
    ]
    osv = _json("osv-scanner.json")
    assert [(f.id, f.package, f.ecosystem) for f in osv.findings] == [("GHSA-xgmw-vgg5-rr4v", "examplelib", "npm")]
    assert parse_json({"something": "else"}) is None


def test_package_lists():
    rpm = parse_text((FIXTURES / "rpm-qa.txt").read_text())
    assert rpm.kind == "rpm -qa list"
    assert [(c.name, c.version) for c in rpm.components] == [
        ("sudo", "1.9.15p5"),
        ("kernel-core", "5.10.230"),
        ("bash", "5.1.8"),
        ("openssl-libs", "3.0.7"),
    ]
    dpkg = parse_text((FIXTURES / "dpkg-l.txt").read_text())
    assert dpkg.kind == "dpkg -l list"
    assert [(c.name, c.version) for c in dpkg.components] == [
        ("sudo", "1.8.20p2"),
        ("linux-image-4.9.0-8-amd64", "4.9.88"),
        ("libc6", "2.24"),
    ]
    query = parse_text("sudo\t1.9.13p3-1+deb12u1\nbash\t5.2.15-2+b2\n")
    assert query.kind == "dpkg-query -W list"
    assert [c.version for c in query.components] == ["1.9.13p3", "5.2.15"]
    assert parse_text("CVE-2021-44228 is bad\nso is this line\n") is None


def test_deb_upstream():
    assert deb_upstream("1:2.36.1+dfsg-1") == "2.36.1"
    assert deb_upstream("1.8.20p2-1+deb9u1") == "1.8.20p2"
    assert deb_upstream("5.2.15") == "5.2.15"


def test_strip_subpackage_suffix():
    from cvecat_mcp.affected import strip_subpackage_suffix as cut

    assert cut("openssh-server") == "openssh"
    assert cut("openssh-clients") == "openssh"
    assert cut("openssl-libs") == "openssl"
    assert cut("libssl-dev") == "libssl"
    assert cut("openssh-server-common") == "openssh"
    assert cut("openssh") is None
    assert cut("sudo") is None
    assert cut("x-server") is None  # too short to be a product
    assert cut("n/a-common") is None  # placeholder
    assert cut(None) is None
