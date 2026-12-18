import json

import pytest

from cvecat_mcp import USER_AGENT
from cvecat_mcp.fetch import Fetcher, NotFound, Policy, Unavailable
from cvecat_mcp import tools

pytestmark = pytest.mark.anyio


async def test_user_agent_and_compression(store, site):
    await store.signals()
    req = site.requests[0]
    assert req.headers["User-Agent"] == USER_AGENT
    assert USER_AGENT.startswith("cvecat-mcp/") and "https://github.com/cve-cat/cvecat-mcp" in USER_AGENT
    assert "gzip" in req.headers["Accept-Encoding"]


async def test_only_versioned_paths(store):
    for bad in ("signals.json", "status.json", "v2/x.json", "v1/../status.json", "v1/x.xml", "https://evil/x.json"):
        with pytest.raises(ValueError):
            await store.fetcher.get_json(bad)


async def test_no_refetch_within_five_minutes_then_conditional(store, site, clock):
    await store.signals()
    await store.signals()
    assert site.count("/v1/signals.json") == 1
    clock.advance(299)
    await store.signals()
    assert site.count("/v1/signals.json") == 1
    clock.advance(2)
    await store.signals()
    assert site.count("/v1/signals.json") == 2
    assert site.requests[-1].headers.get("If-None-Match")


async def test_min_refresh_floor_beats_short_max_age(make_store, site, clock):
    store = make_store(Policy(min_refresh_seconds=600))
    await store.signals()
    clock.advance(400)  # past max-age=300, under the 600 floor
    await store.signals()
    assert site.count("/v1/signals.json") == 1


async def test_disk_cache_shared_by_a_new_session(make_store, site, clock, tmp_path):
    first = make_store(cache_dir=tmp_path / "shared")
    await first.signals()
    second = make_store(cache_dir=tmp_path / "shared")
    await second.signals()
    assert site.count("/v1/signals.json") == 1  # still fresh: no request at all
    clock.advance(600)
    third = make_store(cache_dir=tmp_path / "shared")
    await third.signals()
    assert site.count("/v1/signals.json") == 2
    assert site.requests[-1].headers.get("If-None-Match")  # conditional: a 304


async def test_unavailable_without_cache(store, site):
    site.down = True
    with pytest.raises(Unavailable):
        await store.signals()
    # retried, but a bounded number of times
    assert site.count("/v1/signals.json") == store.fetcher.policy.retries + 1


async def test_recent_cache_served_with_warning_when_down(store, site, clock):
    await store.signals()
    clock.advance(3600)
    site.down = True
    snap = await store.signals()
    info = snap.describe(clock())
    assert "could not be reached" in info["warning"]


async def test_old_cache_not_served_when_down(store, site, clock):
    await store.signals()
    clock.advance(49 * 3600)
    site.down = True
    with pytest.raises(Unavailable):
        await store.signals()


async def test_server_error_retries_then_fails(store, site):
    site.status_override["/v1/signals.json"] = 503
    with pytest.raises(Unavailable):
        await store.signals()
    assert site.count("/v1/signals.json") == 3


async def test_bad_schema_is_unavailable_not_empty(store, site):
    site.overrides["/v1/signals.json"] = json.dumps({"schema_version": 2, "signals": []}).encode()
    with pytest.raises(Unavailable):
        await store.signals()


async def test_404_is_remembered_across_sessions(make_store, site, tmp_path):
    s1 = make_store(cache_dir=tmp_path / "c")
    with pytest.raises(NotFound):
        await s1.fetcher.get_json("v1/CVE-2099-0001.json")
    s2 = make_store(cache_dir=tmp_path / "c")
    assert s2.fetcher.known_missing("v1/CVE-2099-0001.json")
    assert s2.fetcher.recent_not_found_count() == 1


async def test_stale_detection(store, clock):
    snap = await store.signals()
    assert snap.describe(clock())["stale"] is False
    clock.advance(3 * 24 * 3600)
    snap.fetched.from_cache_after_error = None
    info = snap.describe(clock())
    assert info["stale"] is True and "hours ago" in info["warning"]


async def test_guarded_lookups_stop_well_short_of_ban(make_store, site):
    """30 unknown IDs, every one a 404: at most 10 requests reach the site."""
    store = make_store()
    for n in range(30):
        result = await tools.get_vulnerability(store, f"CVE-2099-{n:04d}")
        assert result["status"] in ("not_found", "not_checked")
    record_requests = [r for r in site.requests if r.url.path.startswith("/v1/CVE-2099-")]
    assert len(record_requests) == store.fetcher.policy.lookup_cap_per_session == 10
    assert len(record_requests) < 30  # the site's ban threshold


async def test_guard_counts_404s_across_sessions(make_store, site, tmp_path):
    """Several sessions sharing a machine cannot add up to a ban."""
    total = 0
    for _ in range(5):
        store = make_store(cache_dir=tmp_path / "shared")
        for n in range(10):
            await tools.get_vulnerability(store, f"CVE-2098-{total:04d}")
            total += 1
    record_requests = [r for r in site.requests if r.url.path.startswith("/v1/CVE-2098-")]
    assert len(record_requests) == Policy().not_found_limit


async def test_guard_window_expires(make_store, site, clock, tmp_path):
    store = make_store(Policy(lookup_cap_per_session=100), cache_dir=tmp_path / "c")
    for n in range(12):
        await tools.get_vulnerability(store, f"CVE-2097-{n:04d}")
    assert len([r for r in site.requests if "/CVE-2097-" in r.url.path]) == 10
    clock.advance(601)
    await tools.get_vulnerability(store, "CVE-2097-0100")
    assert len([r for r in site.requests if "/CVE-2097-" in r.url.path]) == 11


async def test_indexed_ids_are_not_capped(make_store, site):
    store = make_store(Policy(lookup_cap_per_session=0))
    result = await tools.get_vulnerability(store, "CVE-2021-44228")
    assert result["status"] == "found"


async def test_same_missing_id_requested_once(store, site):
    for _ in range(5):
        await tools.get_vulnerability(store, "CVE-2099-7777")
    assert site.count("/v1/CVE-2099-7777.json") == 1


async def test_cache_dir_unwritable_still_works(site, clock, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    fetcher = Fetcher(cache_dir=blocker / "sub", transport=site.transport, clock=clock)
    from cvecat_mcp.data import Store

    store = Store(fetcher, clock=clock)
    snap = await store.signals()
    assert snap.rows


def test_cache_file_names_are_portable(tmp_path):
    fetcher = Fetcher(cache_dir=tmp_path)
    body, meta = fetcher._files("v1/OSV-2024:1.json")
    assert ":" not in body.name and ":" not in meta.name
    assert fetcher._files("v1/OSV-2024_1.json")[0] != body  # no collision
