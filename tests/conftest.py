"""A fake cve.cat served from tests/fixtures/site: no network in any test."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import httpx2
import pytest

from cvecat_mcp.data import Store
from cvecat_mcp.fetch import Fetcher, Policy

FIXTURES = Path(__file__).parent / "fixtures"
SITE_DIR = FIXTURES / "site"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc).timestamp()


class Clock:
    def __init__(self, now: float = NOW) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeSite:
    """Serves the fixture tree with ETags, 304s and 404s, and records every request."""

    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.down = False
        self.status_override: dict[str, int] = {}
        self.overrides: dict[str, bytes] = {}

    def count(self, path: str) -> int:
        return sum(1 for r in self.requests if r.url.path == path)

    def paths(self) -> Counter:
        return Counter(r.url.path for r in self.requests)

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if self.down:
            raise httpx2.ConnectError("down", request=request)
        path = request.url.path
        if path in self.status_override:
            return httpx2.Response(self.status_override[path])
        body = self.overrides.get(path)
        if body is None:
            file = SITE_DIR / path.lstrip("/")
            if not file.is_file():
                return httpx2.Response(404, text="not found")
            body = file.read_bytes()
        etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
        headers = {"ETag": etag, "Cache-Control": "public, max-age=300", "Content-Type": "application/json"}
        if request.headers.get("If-None-Match") == etag:
            return httpx2.Response(304, headers=headers)
        return httpx2.Response(200, content=body, headers=headers)

    @property
    def transport(self) -> httpx2.MockTransport:
        return httpx2.MockTransport(self.handler)


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def site() -> FakeSite:
    return FakeSite()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def make_store(site, clock, tmp_path):
    async def no_sleep(_seconds):
        return None

    def make(policy: Policy | None = None, cache_dir: Path | None = None) -> Store:
        fetcher = Fetcher(
            cache_dir=cache_dir or tmp_path / "cache",
            policy=policy,
            transport=site.transport,
            clock=clock,
            sleep=no_sleep,
        )
        return Store(fetcher, clock=clock)

    return make


@pytest.fixture
def store(make_store) -> Store:
    return make_store()
