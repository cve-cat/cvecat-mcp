"""cve.cat's public files, validated, parsed once and kept in memory."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote

from . import SITE
from .affected import AffectedIndex
from .fetch import Fetched, Fetcher, Guard, NotFound, Unavailable

STALE_HOURS = 48


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(value[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def record_page(vuln_id: str) -> str:
    return f"{SITE}/{quote(vuln_id, safe='-._:')}/"


def record_json_path(vuln_id: str) -> str:
    return f"v1/{quote(vuln_id, safe='-._:')}.json"


@dataclass
class Snapshot:
    """One parsed file and where and when it came from."""

    fetched: Fetched
    generated_at: str | None
    rows: list[dict[str, Any]]
    extra: dict[str, Any] = field(default_factory=dict)
    by_id: dict[str, dict[str, Any]] = field(default_factory=dict)

    def describe(self, now: float) -> dict[str, Any]:
        info: dict[str, Any] = {"file": self.fetched.url, "generated_at": self.generated_at}
        built = parse_time(self.generated_at)
        if built is not None:
            age = (now - built.timestamp()) / 3600
            info["age_hours"] = round(age, 1)
            info["stale"] = age > STALE_HOURS
            if age > STALE_HOURS:
                info["warning"] = (
                    f"This file was built {age:.0f} hours ago; results may miss recent changes."
                )
        if self.fetched.from_cache_after_error:
            info["warning"] = (info.get("warning", "") + " " + self.fetched.from_cache_after_error).strip()
        return info


def _check(fetched: Fetched, list_key: str, what: str) -> tuple[list[dict[str, Any]], str | None]:
    data = fetched.data
    if not isinstance(data, dict) or data.get("schema_version") not in (1, "1"):
        raise Unavailable(f"{fetched.url} is not a version 1 {what}.")
    rows = data.get(list_key)
    if not isinstance(rows, list):
        raise Unavailable(f"{fetched.url} has no {list_key} list.")
    generated = data.get("generated_at")
    return [r for r in rows if isinstance(r, dict)], generated if isinstance(generated, str) else None


class Store:
    def __init__(self, fetcher: Fetcher, clock: Callable[[], float] = time.time) -> None:
        self.fetcher = fetcher
        self.guard = Guard(fetcher)
        self.clock = clock
        self._snapshots: dict[str, tuple[Any, Snapshot]] = {}

    def _cached(self, fetched: Fetched) -> Snapshot | None:
        hit = self._snapshots.get(fetched.path)
        if hit and hit[0] is fetched.data:
            return hit[1]
        return None

    def _keep(self, fetched: Fetched, snap: Snapshot) -> Snapshot:
        self._snapshots[fetched.path] = (fetched.data, snap)
        return snap

    async def _list_file(self, path: str, list_key: str, what: str, key: str | None = "id") -> Snapshot:
        try:
            fetched = await self.fetcher.get_json(path)
        except NotFound as exc:
            raise Unavailable(f"{SITE}/{path} was not found.") from exc
        snap = self._cached(fetched)
        if snap is not None:
            snap.fetched = fetched
            return snap
        rows, generated = _check(fetched, list_key, what)
        snap = Snapshot(fetched=fetched, generated_at=generated, rows=rows)
        if key:
            snap.by_id = {r[key]: r for r in rows if isinstance(r.get(key), str)}
        extra = {k: v for k, v in fetched.data.items() if k not in (list_key,)}
        snap.extra = extra
        return self._keep(fetched, snap)

    async def signals(self) -> Snapshot:
        return await self._list_file("v1/signals.json", "signals", "signals index")

    async def summaries(self) -> Snapshot:
        snap = await self._list_file("v1/index.json", "summaries", "summaries index")
        if "aliases" not in snap.extra:
            aliases: dict[str, str] = {}
            for row in snap.rows:
                for alias in row.get("aliases") or []:
                    if isinstance(alias, str) and isinstance(row.get("id"), str):
                        aliases.setdefault(alias.upper(), row["id"])
            snap.extra["aliases"] = aliases
        return snap

    async def affected(self) -> Snapshot:
        """The affected-products index; `extra["index"]` is its AffectedIndex."""
        snap = await self._list_file("v1/affected.json", "records", "affected-products index")
        if "index" not in snap.extra:
            snap.extra["index"] = AffectedIndex.build(snap.rows)
        return snap

    async def changes(self) -> Snapshot:
        return await self._list_file("v1/changes.json", "changes", "change log", key=None)

    async def vendors(self) -> Snapshot:
        return await self._list_file("v1/vendors.json", "vendors", "vendor list", key="slug")

    async def pulse_index(self) -> Snapshot:
        return await self._list_file("pulse/v1/index.json", "metrics", "Pulse index")

    async def vendor(self, slug: str) -> Snapshot:
        vendors = await self.vendors()
        if slug not in vendors.by_id:
            raise KeyError(slug)
        return await self._list_file(f"v1/vendors/{quote(slug, safe='-._')}.json", "entries", "vendor feed", key=None)

    async def pulse_metric(self, metric_id: str) -> Snapshot:
        index = await self.pulse_index()
        meta = index.by_id.get(metric_id)
        if meta is None:
            raise KeyError(metric_id)
        path = meta.get("json") if isinstance(meta.get("json"), str) else f"/pulse/v1/{metric_id}.json"
        if not path.startswith("/pulse/v1/"):
            raise Unavailable(f"Pulse index gives an unexpected path for {metric_id}.")
        return await self._list_file(path.lstrip("/"), "rows", "Pulse metric", key=None)

    async def resolve(self, vuln_id: str) -> tuple[str, dict | None, dict | None, str | None]:
        """Find an ID in the indexes: (canonical id, signal, summary, matched_via).

        A GHSA or other alias listed on a summarised record resolves to that
        record's ID.
        """
        signals = await self.signals()
        summaries = await self.summaries()
        sig = signals.by_id.get(vuln_id)
        summ = summaries.by_id.get(vuln_id)
        if sig is None and summ is None:
            canonical = summaries.extra["aliases"].get(vuln_id.upper())
            if canonical:
                return canonical, signals.by_id.get(canonical), summaries.by_id.get(canonical), "alias"
        return vuln_id, sig, summ, None

    async def record(self, vuln_id: str, indexed: bool) -> tuple[Fetched | None, str | None]:
        """The full record, or (None, reason) when it is not fetched or not found.

        `indexed` says the ID is in signals.json or index.json, so the file is
        known to exist; anything else goes through the guard.
        """
        path = record_json_path(vuln_id)
        if not indexed:
            refusal = self.guard.check(path)
            if refusal:
                return None, f"not looked up: {refusal}"
            self.guard.spend()
        try:
            return await self.fetcher.get_json(path), None
        except NotFound:
            return None, "not_found"
