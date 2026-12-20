import csv
import io

import pytest

from cvecat_mcp import tools
from cvecat_mcp.fetch import Unavailable
from cvecat_mcp.tools import InputError

from conftest import FIXTURES

pytestmark = pytest.mark.anyio


# -- find_by_product -----------------------------------------------------------------


async def test_product_and_version(store, site):
    r = await tools.find_by_product(store, product="sudo", version="1.9.15")
    (row,) = r["rows"]
    assert row["id"] == "CVE-2024-0003"
    assert (row["affected_status"], row["fixed_in"]) == ("affected", "1.9.17p1")
    assert row["url"] == "https://cve.cat/CVE-2024-0003/"
    assert row["label"] == "Reported" and row["meets_criteria"] is False
    assert row["cvss_vector"].startswith("CVSS:3.1/")
    assert r["matched_products"] == [{"vendor": "Sudo project", "product": "Sudo", "entries": 1}]
    assert "not a full vulnerability database" in r["coverage_note"]
    assert r["data"]["affected"]["generated_at"] == "2026-12-18T11:37:00Z"
    # Index files only: never a per-record request.
    assert set(site.paths()) == {"/v1/signals.json", "/v1/index.json", "/v1/affected.json"}


async def test_out_of_range_is_counted_not_listed(store):
    r = await tools.find_by_product(store, product="sudo", version="1.8.20p2")
    assert r["rows"] == []
    assert r["summary"]["left_out_by_version"] == {"unaffected_per_source": 1}
    assert "include_out_of_range" in r["out_of_range_note"]
    r = await tools.find_by_product(store, product="sudo", version="1.8.20p2", include_out_of_range=True)
    assert r["rows"][0]["affected_status"] == "unaffected_per_source"


async def test_kernel(store):
    r = await tools.find_by_product(store, product="Linux", vendor="linux", version="5.10.230")
    row = r["rows"][0]
    assert (row["id"], row["affected_status"], row["fixed_in"]) == ("CVE-2024-0001", "affected", "5.10.231")
    assert row["fix_note"] == "first unaffected version on this branch"
    assert "unaffected: < 5.4" in row["affected_versions"]
    r = await tools.find_by_product(store, product="kernel", version="4.9.88")
    assert r["rows"] == [] and r["summary"]["left_out_by_version"] == {"unaffected_per_source": 1}


async def test_purl_and_unknown(store):
    r = await tools.find_by_product(store, purl="pkg:pypi/django@4.2.3")
    row = r["rows"][0]
    assert (row["id"], row["matched_via"], row["fixed_in"]) == ("CVE-2024-0004", "purl", "4.2.17")
    assert row["meets_criteria"] and row["reasons"] == "in CISA KEV"
    r = await tools.find_by_product(store, product="sudo", version="1.9.17")
    assert r["rows"][0]["affected_status"] == "unknown"
    assert "check by hand" in r["affected_status_meanings"]["unknown"]


async def test_vendor_history_and_criteria(store):
    r = await tools.find_by_product(store, vendor="acme")
    assert {x["id"]: x["affected_status"] for x in r["rows"]} == {
        "CVE-2024-0002": "version_not_given",
        "CVE-2024-0005": "versions_not_stated",
    }
    assert "of any age" in r["version_note"]
    r = await tools.find_by_product(store, vendor="acme", only_meeting_criteria=True)
    assert r["rows"] == []


async def test_no_match_gives_candidates(store):
    r = await tools.find_by_product(store, product="widget")
    assert r["status"] == "no_match"
    assert {c["product"] for c in r["candidates"]} == {"Widget Server", "Widget Agent"}
    assert "not an all-clear" in r["message"]


async def test_find_input_errors_and_csv(store):
    with pytest.raises(InputError):
        await tools.find_by_product(store)
    with pytest.raises(InputError):
        await tools.find_by_product(store, purl="django")
    r = await tools.find_by_product(store, product="log4j-core", output="csv")
    table = list(csv.DictReader(io.StringIO(r["csv"])))
    assert table[0]["id"] == "CVE-2021-44228" and table[0]["affected_status"] == "version_not_given"


async def test_find_unavailable_is_not_an_all_clear(store, site):
    site.status_override["/v1/affected.json"] = 503
    with pytest.raises(Unavailable):
        await tools.find_by_product(store, product="sudo")


# -- check_vulnerabilities with packages ------------------------------------------------------


def _rows(r):
    return {(x["id"], x.get("package")): x for x in r["rows"]}


async def test_check_cyclonedx(store):
    r = await tools.check_vulnerabilities(store, path=str(FIXTURES / "cyclonedx.json"))
    rows = _rows(r)
    assert r["input"]["read"][0].endswith("CycloneDX JSON, 2 findings with a CVE or GHSA ID, 5 packages")
    log4j = rows[("CVE-2021-44228", "log4j-core")]
    assert (log4j["matched_via"], log4j["affected_status"], log4j["cvecat_fixed_in"]) == ("purl", "affected", "2.15.0")
    django = rows[("CVE-2024-0004", "Django")]
    assert django["affected_status"] == "affected" and django["cvecat_fixed_in"] == "4.2.17"
    # The scanner's own finding stays, with what cve.cat's ranges say.
    assert rows[("GHSA-xgmw-vgg5-rr4v", "examplelib")]["affected_status"] == "unaffected_per_source"
    sudo = rows[("CVE-2024-0003", "sudo")]
    assert sudo["affected_status"] == "affected" and sudo["caveat"].startswith("upstream ranges")
    assert any("backport" in w for w in r["input"]["warnings"])
    assert r["summary"]["packages_read"] == 5
    assert "coverage_note" in r


async def test_check_rpm_and_dpkg(store):
    r = await tools.check_vulnerabilities(store, text=(FIXTURES / "rpm-qa.txt").read_text())
    rows = _rows(r)
    kernel = rows[("CVE-2024-0001", "kernel-core")]
    assert kernel["affected_status"] == "affected" and kernel["cvecat_fixed_in"] == "5.10.231"
    assert kernel["matched_via"].startswith("name alias")
    assert rows[("CVE-2024-0003", "sudo")]["affected_status"] == "affected"
    r = await tools.check_vulnerabilities(store, path=str(FIXTURES / "dpkg-l.txt"))
    assert r["rows"] == []
    assert r["summary"]["matches_out_of_range"] == 2
    assert "out_of_range_note" in r


async def test_check_scanner_formats(store):
    r = await tools.check_vulnerabilities(store, path=str(FIXTURES / "trivy.json"))
    rows = _rows(r)
    assert rows[("CVE-2024-0003", "sudo")]["caveat"]
    # Trivy says 5.0.11 is vulnerable; cve.cat's source says it is not: both are shown.
    django = rows[("CVE-2024-0004", "django")]
    assert django["fixed_in"] == "5.0.10" and django["affected_status"] == "unaffected_per_source"
    r = await tools.check_vulnerabilities(store, path=str(FIXTURES / "grype.json"))
    assert {x["id"] for x in r["rows"]} == {"GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"}
    assert all(x["affected_status"] == "affected" for x in r["rows"])
    r = await tools.check_vulnerabilities(store, path=str(FIXTURES / "osv-scanner.json"))
    (row,) = r["rows"]
    assert (row["affected_status"], row["cvecat_fixed_in"]) == ("affected", "1.2.3")


async def test_check_ids_still_work_without_affected_index(store, site):
    site.status_override["/v1/affected.json"] = 503
    r = await tools.check_vulnerabilities(store, ids=["CVE-2021-44228"])
    assert r["rows"][0]["label"] == "Widespread"
    assert any("affected-products index could not be read" in w for w in r["input"]["warnings"])
    with pytest.raises(Unavailable):
        await tools.check_vulnerabilities(store, text=(FIXTURES / "rpm-qa.txt").read_text())


async def test_check_plain_ids_gain_record_details(store):
    r = await tools.check_vulnerabilities(store, ids=["CVE-2021-44228"])
    row = r["rows"][0]
    assert row["cwes"] == "CWE-502, CWE-917" and row["ssvc_automatable"] == "yes"
    assert row["tldr"]
    # Package columns stay out when no row has them.
    assert "affected_status" not in row and "package" not in row


# -- strip_suffixes --------------------------------------------------------------------


async def test_find_strip_suffixes_is_opt_in(store):
    r = await tools.find_by_product(store, product="sudo-devel", version="1.9.15")
    assert r["status"] == "no_match"
    assert "strip_suffixes" in r["suffix_hint"]
    r = await tools.find_by_product(store, product="sudo-devel", version="1.9.15", strip_suffixes=True)
    (row,) = r["rows"]
    assert (row["id"], row["affected_status"]) == ("CVE-2024-0003", "affected")
    assert row["matched_via"] == "name after suffix strip (sudo-devel to sudo)"
    assert "suffix_match_note" in r and r["asked"]["strip_suffixes"] is True
    # An exact name is never relabelled, and needs no note.
    r = await tools.find_by_product(store, product="sudo", version="1.9.15", strip_suffixes=True)
    assert r["rows"][0]["matched_via"] == "name" and "suffix_match_note" not in r


async def test_check_strip_suffixes_is_opt_in(store):
    text = "sudo-devel-1.9.15p5-3.el9.x86_64\nbash-5.1.8-9.el9.x86_64\n"
    r = await tools.check_vulnerabilities(store, text=text)
    assert r["rows"] == []
    assert "1 package name(s)" in r["suffix_hint"] and "sudo-devel" in r["suffix_hint"]
    r = await tools.check_vulnerabilities(store, text=text, strip_suffixes=True)
    (row,) = r["rows"]
    assert (row["id"], row["package"], row["affected_status"]) == ("CVE-2024-0003", "sudo-devel", "affected")
    assert row["matched_via"] == "name after suffix strip (sudo-devel to sudo)"
    assert row["caveat"] and "suffix_match_note" in r and "suffix_hint" not in r
