import csv
import io
import json

import pytest

from cvecat_mcp import tools
from cvecat_mcp.tools import InputError, is_exploit_link

from conftest import FIXTURES

pytestmark = pytest.mark.anyio


# -- check_vulnerabilities -------------------------------------------------------


async def test_check_ids_defaults_match_the_action(store, site):
    r = await tools.check_vulnerabilities(
        store, ids=["cve-2021-44228", "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004", "CVE-2099-0001", "CVE-2099-1", "bogus"]
    )
    rows = r["rows"]
    meeting = [x["id"] for x in rows if x["meets_criteria"]]
    # Widespread, then Active, then KEV-only; Confirmed and Reported fall below active.
    assert meeting == ["CVE-2021-44228", "CVE-2024-0001", "CVE-2024-0004"]
    assert [x["id"] for x in rows if not x["meets_criteria"]] == ["CVE-2024-0002", "CVE-2024-0003"]
    assert rows[0]["reasons"] == "label Widespread; in CISA KEV"
    assert rows[0]["exploited_by"] == "CISA KEV, CISA SSVC, VulnCheck KEV, CIRCL honeypots"
    assert rows[0]["url"] == "https://cve.cat/CVE-2021-44228/"
    assert rows[0]["headline"].startswith("Apache Log4j2")
    assert r["input"]["invalid_ids"] == ["CVE-2099-1", "bogus"]
    assert r["ids_without_signal"] == ["CVE-2099-0001"]
    assert r["summary"]["ids_meeting_criteria"] == 3
    assert r["data"]["signals"]["generated_at"] == "2026-12-18T11:37:00Z"
    assert "CC BY 4.0" in r["attribution"]
    # One request per index file, never one per ID.
    assert set(site.paths()) == {"/v1/signals.json", "/v1/index.json", "/v1/affected.json"}


async def test_check_criteria_options(store):
    r = await tools.check_vulnerabilities(store, ids=["CVE-2024-0003", "CVE-2024-0004", "GHSA-xgmw-vgg5-rr4v"],
                                          min_label="reported", kev=False, min_rating="high")
    meeting = {x["id"]: x["reasons"] for x in r["rows"] if x["meets_criteria"]}
    assert meeting == {"CVE-2024-0003": "label Reported", "GHSA-xgmw-vgg5-rr4v": "rated high by cve.cat"}
    assert "or rated high or above" in r["criteria"]


async def test_check_snyk_file(store):
    r = await tools.check_vulnerabilities(store, path=str(FIXTURES / "snyk-all-projects.json"))
    assert r["input"]["read"][0].endswith("Snyk JSON, 2 project(s), 6 findings with a CVE or GHSA ID")
    rows = {(x["id"], x["package"]): x for x in r["rows"]}
    alias = rows[("GHSA-jfh8-c2jp-5v3q", "loglib")]
    assert alias["matched_via"] == "alias of CVE-2021-44228"
    assert alias["label"] == "Widespread" and alias["meets_criteria"]
    assert alias["url"] == "https://cve.cat/CVE-2021-44228/"
    widget = rows[("CVE-2024-0001", "acme-widget")]
    assert widget["upgrade_to"] == "acme-widget@1.4.0" and widget["fixed_in"] == "1.4.0"
    assert ("CVE-2024-0002", "acme-widget") not in rows
    assert r["ids_without_signal"] == ["CVE-2024-0009"]
    assert any("no CVE or GHSA ID" in w for w in r["input"]["warnings"])


async def test_check_snyk_pasted_csv_output(store):
    text = (FIXTURES / "snyk-npm.json").read_text()
    r = await tools.check_vulnerabilities(store, text=text, output="csv", include_no_signal=True)
    table = list(csv.DictReader(io.StringIO(r["csv"])))
    assert "rows" not in r
    assert table[0]["id"] == "GHSA-jfh8-c2jp-5v3q" and table[0]["package"] == "loglib"
    assert {"package", "version", "upgrade_to", "url"} <= set(table[0])
    quiet = [t for t in table if t["id"] == "CVE-2024-0009"][0]
    assert quiet["meets_criteria"] == "False" and quiet["label"] == ""


async def test_check_unknown_id_gets_no_page_link(store, site):
    """An ID in neither index may not exist: no guessed link, no lookup."""
    r = await tools.check_vulnerabilities(store, ids=["CVE-2099-99999", "CVE-2021-44228"], include_no_signal=True)
    rows = {x["id"]: x for x in r["rows"]}
    unknown = rows["CVE-2099-99999"]
    assert unknown["url"] is None and unknown["in_indexes"] is False
    assert rows["CVE-2021-44228"]["url"] == "https://cve.cat/CVE-2021-44228/"
    assert rows["CVE-2021-44228"]["in_indexes"] is True
    assert "no page is linked" in r["note_without_signal"]
    assert "cve.cat/CVE-2099-99999" not in json.dumps(r)
    assert not [q for q in site.requests if "CVE-2099" in q.url.path]
    # CSV: the cell is empty, never a guessed URL.
    r = await tools.check_vulnerabilities(store, ids=["CVE-2099-99999"], include_no_signal=True, output="csv")
    row = list(csv.DictReader(io.StringIO(r["csv"])))[0]
    assert row["url"] == "" and row["in_indexes"] == "False"
    assert "cve.cat/CVE-2099-99999" not in r["csv"]
    # Without include_no_signal the ID is listed, unlinked, with the note.
    r = await tools.check_vulnerabilities(store, ids=["CVE-2099-99999"])
    assert r["ids_without_signal"] == ["CVE-2099-99999"] and "note_without_signal" in r
    assert not [q for q in site.requests if "CVE-2099" in q.url.path]


async def test_check_plain_ids_drop_empty_finding_columns(store):
    r = await tools.check_vulnerabilities(store, ids=["CVE-2021-44228"])
    assert "package" not in r["rows"][0]


async def test_check_unknown_json_counts_every_id_with_warning(store):
    r = await tools.check_vulnerabilities(store, path=str(FIXTURES / "not-snyk.json"))
    assert any("not recognised as Snyk" in w for w in r["input"]["warnings"])
    assert r["summary"]["ids_checked"] == 2


async def test_check_clean_snyk_is_an_answer(store):
    r = await tools.check_vulnerabilities(store, path=str(FIXTURES / "snyk-clean.json"))
    assert r["summary"]["ids_checked"] == 0 and r["rows"] == []


async def test_check_input_errors(store, tmp_path):
    with pytest.raises(InputError):
        await tools.check_vulnerabilities(store)
    with pytest.raises(InputError):
        await tools.check_vulnerabilities(store, ids=["CVE-2024-0001"], min_label="hot")
    with pytest.raises(InputError):
        await tools.check_vulnerabilities(store, path=str(tmp_path / "missing.json"))


async def test_check_truncates(store):
    r = await tools.check_vulnerabilities(store, ids=["CVE-2021-44228", "CVE-2024-0001"], max_rows=1)
    assert len(r["rows"]) == 1 and "truncated" in r


# -- get_vulnerability ---------------------------------------------------------------


async def test_get_full_record_without_exploit_links(store):
    r = await tools.get_vulnerability(store, "cve-2021-44228")
    assert r["status"] == "found"
    assert r["summary"]["rating"] == "critical"
    assert r["summary"]["remediation"][0]["text"].startswith("Upgrade to 2.17.1")
    assert r["risk"]["label"] == "Widespread" and "current" in r["risk"]["label_meaning"]
    assert r["exploitation"]["reported_by"] == ["CISA KEV", "CISA SSVC", "VulnCheck KEV", "CIRCL honeypots"]
    assert r["exploitation"]["cisa_kev"]["known_ransomware_use"] == "Known"
    assert r["exploitation"]["honeypots"][0]["days"] == 30
    assert r["references"] == [
        "https://logging.apache.org/log4j/2.x/security.html",
        "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
        "https://github.com/apache/logging-log4j2/pull/608",
    ]
    assert r["references_left_out"] == 5
    code = r["public_exploit_code"]
    assert code["metasploit"] == {"modules": 2, "exploit_modules": 1, "best_rank": "excellent", "first_seen": "2021-12-14T00:00:00Z"}
    assert code["github_repos_naming_it"]["repos"] == 412
    assert [s["url"] for s in r["summary"]["sources"]][3] is None  # PoC source link dropped
    assert r["affected"][1]["versions_total"] == 25 and len(r["affected"][1]["versions"]) == 20
    blob = json.dumps(r)
    for bad in ("exploit-db.com", "packetstorm", "rapid7.com/db/modules", "someone/", "gist.github"):
        assert bad not in blob


async def test_get_by_alias(store):
    r = await tools.get_vulnerability(store, "GHSA-JFH8-C2JP-5V3Q")
    assert r["id"] == "CVE-2021-44228" and "alias" in r["matched_via"]


async def test_get_record_without_summary(store):
    r = await tools.get_vulnerability(store, "CVE-2024-0005")
    assert r["summary"] is None and "No reviewed cve.cat summary" in r["summary_note"]


async def test_get_unindexed_but_existing(store, site):
    r = await tools.get_vulnerability(store, "CVE-2023-9999")
    assert r["status"] == "found" and r["title"] == "An ordinary record with no signal"
    assert store.guard.used == 1
    assert r["url"] == "https://cve.cat/CVE-2023-9999/"  # confirmed by the lookup


async def test_get_not_found(store):
    r = await tools.get_vulnerability(store, "CVE-2099-0001")
    assert r["status"] == "not_found" and r["url"] is None and "No page is linked" in r["url_note"]
    r = await tools.get_vulnerability(store, "CVE-2099-0001")
    assert r["status"] == "not_checked" and "not found on cve.cat recently" in r["message"]
    assert r["url"] is None


async def test_get_not_checked_has_no_link(make_store):
    from cvecat_mcp.fetch import Policy

    store = make_store(Policy(lookup_cap_per_session=0))
    r = await tools.get_vulnerability(store, "CVE-2023-9999")
    assert r["status"] == "not_checked" and r["url"] is None
    assert "cve.cat/CVE-2023-9999" not in json.dumps(r)


async def test_get_invalid(store, site):
    with pytest.raises(InputError):
        await tools.get_vulnerability(store, "../../etc/passwd")
    assert site.requests == []


def test_exploit_link_filter():
    keep = [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
        "https://github.com/apache/logging-log4j2/commit/abc",
        "https://github.com/owner/repo/security/advisories/GHSA-aaaa-bbbb-cccc",
        "https://gitlab.com/group/proj/-/issues/12",
        "https://github.com/owner/repo/releases/tag/v1.2",
    ]
    drop = [
        "https://github.com/someone/CVE-2021-44228",
        "https://github.com/someone/poc/blob/main/x.py",
        "https://www.exploit-db.com/exploits/1",
        "https://packetstormsecurity.com/files/1/x.html",
        "https://raw.githubusercontent.com/a/b/main/x.py",
        "https://www.rapid7.com/db/modules/exploit/x/",
        "not a url at all",
    ]
    assert [u for u in keep if is_exploit_link(u)] == []
    assert [u for u in drop if not is_exploit_link(u)] == []
    assert is_exploit_link("https://example.com/advisory", ["exploit"])


# -- recent_changes, search, vendors, pulse --------------------------------------------


async def test_recent_changes(store):
    r = await tools.recent_changes(store, days=7)
    assert [x["id"] for x in r["rows"]] == ["CVE-2024-0001", "CVE-2024-0004"]
    assert r["rows"][0]["change"] == "risk label Confirmed to Active"
    assert r["rows"][1]["change"] == "added to CISA KEV (2024-03-01)"
    r = await tools.recent_changes(store, days=30, kinds=["epss"])
    assert r["rows"][0]["change"] == "EPSS 4.0% to 15.0%"
    r = await tools.recent_changes(store, days=30, min_rating="critical")
    assert [x["id"] for x in r["rows"]] == ["CVE-2024-0002"]
    r = await tools.recent_changes(store, days=30, ids=["cve-2024-0005"])
    assert [x["id"] for x in r["rows"]] == ["CVE-2024-0005"]
    with pytest.raises(InputError):
        await tools.recent_changes(store, kinds=["bogus"])


async def test_search_summaries(store):
    r = await tools.search_summaries(store, query="log4j")
    assert [x["id"] for x in r["rows"]] == ["CVE-2021-44228"]
    r = await tools.search_summaries(store, query="acme bypass")
    assert [x["id"] for x in r["rows"]] == ["CVE-2024-0002"]
    r = await tools.search_summaries(store)
    assert r["rows"][0]["id"] == "GHSA-xgmw-vgg5-rr4v"  # most recently reviewed
    r = await tools.search_summaries(store, kev=True)
    assert [x["id"] for x in r["rows"]] == ["CVE-2021-44228"]
    r = await tools.search_summaries(store, rating="critical", min_label="confirmed", exploited=True)
    assert {x["id"] for x in r["rows"]} == {"CVE-2021-44228", "CVE-2024-0002"}
    r = await tools.search_summaries(store, query="GHSA-jfh8")
    assert [x["id"] for x in r["rows"]] == ["CVE-2021-44228"]


async def test_vendor_activity(store, site):
    r = await tools.vendor_activity(store, "Acme Corp")
    assert r["vendor"]["slug"] == "acme"
    assert r["entries"][0]["label_now"] == "Active"
    assert r["entries"][0]["changes"][0]["change"] == "risk label Confirmed to Active"
    r = await tools.vendor_activity(store, "acme-corporation")  # joined into acme
    assert r["vendor"]["slug"] == "acme"
    r = await tools.vendor_activity(store, "acm")
    assert r["status"] == "ambiguous" and {c["slug"] for c in r["candidates"]} >= {"acme", "acmesoft"}
    r = await tools.vendor_activity(store, "nosuchvendor")
    assert r["status"] == "no_match"
    # Only feeds listed in vendors.json are ever requested.
    assert {p for p in site.paths() if p.startswith("/v1/vendors/")} == {"/v1/vendors/acme.json"}


async def test_exploited_now(store):
    r = await tools.exploited_now(store)
    assert r["rows_total"] == 2 and r["rows"][0]["url"] == "https://cve.cat/CVE-2024-0001/"
    r = await tools.exploited_now(store, vendor="acme", min_label="active")
    assert [x["cve"] for x in r["rows"]] == ["CVE-2024-0001"]
    with pytest.raises(InputError):
        await tools.exploited_now(store, window_days=7)


async def test_pulse_metric(store, site):
    r = await tools.pulse_metric(store)
    assert [m["id"] for m in r["metrics"]] == ["exploited_30d", "exploited_90d", "inflation"]
    r = await tools.pulse_metric(store, "inflation")
    assert r["rows"] == [{"cna": "example"}]
    with pytest.raises(InputError):
        await tools.pulse_metric(store, "nope")
    assert site.count("/pulse/v1/nope.json") == 0
