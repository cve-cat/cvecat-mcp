import json

from cvecat_mcp import snyk
from cvecat_mcp.ids import find_ids, normalize

from conftest import FIXTURES


def test_normalize():
    assert normalize("cve-2024-1234") == "CVE-2024-1234"
    assert normalize(" CVE-2024-123456 ") == "CVE-2024-123456"
    assert normalize("GHSA-XGMW-VGG5-RR4V") == "GHSA-xgmw-vgg5-rr4v"
    assert normalize("PYSEC-2024-12") == "PYSEC-2024-12"
    assert normalize("not an id") is None
    assert normalize("CVE-2024-1") is None
    assert normalize("GHSA-abcd") is None
    assert normalize("CVE-2024-1234/../../x") is None
    assert normalize("") is None
    assert normalize("A-" + "1" * 80) is None


def test_find_ids_matches_the_action():
    text = "cve-2024-0002\nGHSA-XGMW-VGG5-RR4V\nnot an id\nXCVE-2024-0001 CVE-2024-0002 CVE-24-1"
    assert find_ids(text) == ["CVE-2024-0002", "GHSA-xgmw-vgg5-rr4v"]


def load(name):
    return json.loads((FIXTURES / name).read_text())


def test_snyk_detection():
    assert snyk.looks_like_snyk(load("snyk-npm.json"))
    assert snyk.looks_like_snyk(load("snyk-all-projects.json"))
    assert snyk.looks_like_snyk(load("snyk-clean.json"))
    assert not snyk.looks_like_snyk(load("not-snyk.json"))
    assert not snyk.looks_like_snyk({"bomFormat": "CycloneDX", "vulnerabilities": []})
    assert not snyk.looks_like_snyk([])


def test_snyk_parse_groups_paths_and_ignores_descriptions():
    result = snyk.parse(load("snyk-npm.json"))
    by_id = {f.id: f for f in result.findings}
    assert "CVE-2024-0002" not in by_id  # only in a description
    widget = by_id["CVE-2024-0001"]
    assert (widget.package, widget.version, widget.paths) == ("acme-widget", "1.2.3", 2)
    assert widget.fixed_in == ["1.4.0"]
    assert widget.upgrade_to == "acme-widget@1.4.0"
    assert widget.project == "my-app"
    assert widget.scanner_id == "SNYK-JS-ACMEWIDGET-1000001"
    assert by_id["GHSA-jfh8-c2jp-5v3q"].package == "loglib"
    assert by_id["CVE-2024-0003"].scanner_severity == "low"  # lower-case ID normalised
    assert result.without_cve_or_ghsa == ["snyk:lic:npm:somepkg:GPL-3.0"]


def test_snyk_all_projects():
    result = snyk.parse(load("snyk-all-projects.json"))
    assert result.projects == 2
    assert {f.project for f in result.findings} == {"my-app", "my-service"}
