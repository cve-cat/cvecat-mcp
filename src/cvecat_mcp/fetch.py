"""Polite, cached HTTP access to cve.cat's public files.

What this module guarantees, whatever the tools ask of it:

- Only versioned public paths are requested (/v1/..., /pulse/v1/...).
- A file is not requested again within its cache lifetime (Cache-Control
  max-age, and never less than five minutes). After that the request is
  conditional (If-None-Match / If-Modified-Since), so an unchanged file
  costs a 304.
- Files are kept on disk between sessions, so a new session starts with a
  conditional request rather than a full download.
- Every 404 is remembered on disk, across sessions, and requests that could
  404 (see `Guard`) stop well before the site's ban threshold.
- When the site cannot be reached, a cached copy is served only if it is
  recent, and always flagged; otherwise the caller gets `Unavailable`.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import httpx2

from . import SITE, USER_AGENT

log = logging.getLogger(__name__)

_ALLOWED_PATH = re.compile(r"^(?:v1|pulse/v1)/[A-Za-z0-9._:/-]+\.json$")


class Unavailable(Exception):
    """cve.cat could not be reached, or sent something unusable."""


class NotFound(Exception):
    """The site answered 404."""


@dataclass(frozen=True)
class Policy:
    """Limits that keep this client well inside the site's terms.

    The site bans an address for an hour after 30 responses with status 404
    in 10 minutes, and for a week after 5 bans in a day. `not_found_limit`
    keeps a wide margin below that, counted across every session on this
    machine that shares the cache directory.
    """

    min_refresh_seconds: int = 300
    serve_stale_hours: float = 48.0
    lookup_cap_per_session: int = 10
    not_found_window_seconds: int = 600
    not_found_limit: int = 10
    not_found_memory_hours: float = 6.0
    connect_timeout: float = 15.0
    total_timeout: float = 60.0
    retries: int = 2
    retry_delay_seconds: float = 2.0


@dataclass
class Fetched:
    data: Any
    path: str
    url: str
    checked_at: float
    from_cache_after_error: str | None = None


@dataclass
class _Entry:
    body: bytes
    etag: str | None
    last_modified: str | None
    checked_at: float
    max_age: int
    parsed: Any = None
    parsed_ok: bool = False


def default_cache_dir() -> Path:
    env = os.environ.get("CVECAT_MCP_CACHE_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "cvecat-mcp" / "Cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "cvecat-mcp"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "cvecat-mcp"


def _max_age(cache_control: str | None) -> int:
    if cache_control:
        m = re.search(r"max-age=(\d+)", cache_control)
        if m:
            return int(m.group(1))
    return 0


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


class Fetcher:
    def __init__(
        self,
        cache_dir: Path | None = None,
        policy: Policy | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        self.cache_dir = cache_dir or default_cache_dir()
        self.policy = policy or Policy()
        self._transport = transport
        self._clock = clock
        self._sleep = sleep
        self._entries: dict[str, _Entry] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._client: httpx2.AsyncClient | None = None
        self.requests_made = 0

    # -- HTTP -------------------------------------------------------------

    def _http(self) -> httpx2.AsyncClient:
        if self._client is None:
            self._client = httpx2.AsyncClient(
                base_url=SITE,
                headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"},
                timeout=httpx2.Timeout(self.policy.total_timeout, connect=self.policy.connect_timeout),
                follow_redirects=False,
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # -- Disk cache ---------------------------------------------------------

    def _files(self, path: str) -> tuple[Path, Path]:
        # A file name that is valid on every OS (no ":" for Windows), kept
        # unique by a short hash whenever characters were replaced.
        key = path.replace("/", "__")
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", key)
        if safe != key or len(safe) > 120:
            safe = safe[:100] + "-" + hashlib.sha256(path.encode()).hexdigest()[:16]
        key = safe
        base = self.cache_dir / "files"
        return base / key, base / f"{key}.meta"

    def _load(self, path: str) -> _Entry | None:
        if path in self._entries:
            return self._entries[path]
        body_file, meta_file = self._files(path)
        try:
            meta = json.loads(meta_file.read_text("utf-8"))
            body = body_file.read_bytes()
            if hashlib.sha256(body).hexdigest() != meta.get("sha256"):
                return None
            entry = _Entry(
                body=body,
                etag=meta.get("etag"),
                last_modified=meta.get("last_modified"),
                checked_at=float(meta["checked_at"]),
                max_age=int(meta.get("max_age", 0)),
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None
        self._entries[path] = entry
        return entry

    def _save(self, path: str, entry: _Entry, body_changed: bool) -> None:
        self._entries[path] = entry
        body_file, meta_file = self._files(path)
        meta = {
            "path": path,
            "etag": entry.etag,
            "last_modified": entry.last_modified,
            "checked_at": entry.checked_at,
            "max_age": entry.max_age,
            "sha256": hashlib.sha256(entry.body).hexdigest(),
        }
        try:
            if body_changed:
                _write_atomic(body_file, entry.body)
            _write_atomic(meta_file, json.dumps(meta).encode())
        except OSError as exc:  # the in-memory copy still works
            log.warning("could not write cache file for %s: %s", path, exc)

    # -- 404 memory ----------------------------------------------------------

    def _nf_file(self) -> Path:
        return self.cache_dir / "not_found.json"

    def not_found_state(self) -> dict[str, Any]:
        """Recent 404s on this machine: {"events": [time, ...], "ids": {path: time}}."""
        now = self._clock()
        try:
            state = json.loads(self._nf_file().read_text("utf-8"))
            events = [float(t) for t in state.get("events", [])]
            paths = {str(k): float(v) for k, v in state.get("paths", {}).items()}
        except (OSError, ValueError, TypeError, AttributeError):
            events, paths = [], {}
        keep = self.policy.not_found_memory_hours * 3600
        return {
            "events": [t for t in events if now - t < self.policy.not_found_window_seconds],
            "paths": {p: t for p, t in paths.items() if now - t < keep},
        }

    def _record_not_found(self, path: str) -> None:
        state = self.not_found_state()
        now = self._clock()
        state["events"].append(now)
        state["paths"][path] = now
        try:
            _write_atomic(self._nf_file(), json.dumps(state).encode())
        except OSError as exc:
            log.warning("could not record a 404 for %s: %s", path, exc)

    def known_missing(self, path: str) -> bool:
        return path in self.not_found_state()["paths"]

    def recent_not_found_count(self) -> int:
        return len(self.not_found_state()["events"])

    # -- Fetch ----------------------------------------------------------------

    async def get_json(self, path: str) -> Fetched:
        """Return a public JSON file, from cache when it is fresh enough.

        Raises NotFound on 404 and Unavailable when the site cannot be used
        and no recent cached copy exists.
        """
        if not _ALLOWED_PATH.match(path) or ".." in path:
            raise ValueError(f"refusing to fetch {path!r}: not a versioned public JSON path")
        lock = self._locks.setdefault(path, asyncio.Lock())
        async with lock:
            return await self._get_json(path)

    async def _get_json(self, path: str) -> Fetched:
        url = f"{SITE}/{path}"
        entry = self._load(path)
        now = self._clock()
        if entry is not None:
            lifetime = max(entry.max_age, self.policy.min_refresh_seconds)
            if now - entry.checked_at < lifetime:
                return self._parsed(path, url, entry)

        headers = {}
        if entry is not None:
            if entry.etag:
                headers["If-None-Match"] = entry.etag
            if entry.last_modified:
                headers["If-Modified-Since"] = entry.last_modified

        error = None
        response = None
        for attempt in range(self.policy.retries + 1):
            if attempt:
                await self._sleep(self.policy.retry_delay_seconds)
            try:
                self.requests_made += 1
                response = await self._http().get("/" + path, headers=headers)
            except httpx2.HTTPError as exc:
                error = f"could not connect ({type(exc).__name__})"
                response = None
                continue
            if response.status_code in (429,) or response.status_code >= 500:
                error = f"HTTP {response.status_code}"
                continue
            break

        if response is not None and response.status_code == 404:
            self._record_not_found(path)
            raise NotFound(path)

        if response is not None and response.status_code == 304 and entry is not None:
            entry.checked_at = self._clock()
            entry.max_age = _max_age(response.headers.get("Cache-Control")) or entry.max_age
            self._save(path, entry, body_changed=False)
            return self._parsed(path, url, entry)

        if response is not None and response.status_code == 200:
            new = _Entry(
                body=response.content,
                etag=response.headers.get("ETag"),
                last_modified=response.headers.get("Last-Modified"),
                checked_at=self._clock(),
                max_age=_max_age(response.headers.get("Cache-Control")),
            )
            try:
                json.loads(new.body)
            except ValueError:
                error = "the response was not valid JSON"
            else:
                self._save(path, new, body_changed=True)
                return self._parsed(path, url, new)
        elif response is not None and error is None:
            error = f"HTTP {response.status_code}"

        return self._stale_or_fail(path, url, entry, error or "no response")

    def _stale_or_fail(self, path: str, url: str, entry: _Entry | None, error: str) -> Fetched:
        if entry is not None:
            age_h = (self._clock() - entry.checked_at) / 3600
            if age_h <= self.policy.serve_stale_hours:
                fetched = self._parsed(path, url, entry)
                fetched.from_cache_after_error = (
                    f"cve.cat could not be reached ({error}); this is a cached copy last "
                    f"confirmed {age_h:.1f} hours ago."
                )
                return fetched
        raise Unavailable(f"{url}: {error}")

    def _parsed(self, path: str, url: str, entry: _Entry) -> Fetched:
        if not entry.parsed_ok:
            try:
                entry.parsed = json.loads(entry.body)
            except ValueError as exc:
                raise Unavailable(f"{url}: cached copy is not valid JSON") from exc
            entry.parsed_ok = True
        return Fetched(data=entry.parsed, path=path, url=url, checked_at=entry.checked_at)


@dataclass
class Guard:
    """Decides whether a request that might 404 may be made.

    A per-record file (/v1/<ID>.json) is requested freely when the ID is in
    one of the index files (it is known to exist). For any other ID the
    request is a guess, so it is allowed only while:

    - this session has made fewer than `lookup_cap_per_session` such guesses;
    - the ID has not 404ed recently (remembered on disk);
    - fewer than `not_found_limit` 404s happened on this machine in the
      last `not_found_window_seconds`.
    """

    fetcher: Fetcher
    used: int = 0

    def check(self, path: str) -> str | None:
        """None if the guess may go ahead, else the reason it may not."""
        policy = self.fetcher.policy
        if self.fetcher.known_missing(path):
            return "it was not found on cve.cat recently"
        if self.used >= policy.lookup_cap_per_session:
            return (
                f"this session already looked up {self.used} IDs that are in neither index "
                f"(limit {policy.lookup_cap_per_session}), to stay within cve.cat's terms"
            )
        if self.fetcher.recent_not_found_count() >= policy.not_found_limit:
            return "several recent lookups on this machine were not found, so lookups are paused for a few minutes"
        return None

    def spend(self) -> None:
        self.used += 1
