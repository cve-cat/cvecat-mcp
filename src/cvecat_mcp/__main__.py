"""Command line: run the MCP server on stdio, or check that cve.cat is reachable."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from . import USER_AGENT, __version__


def _check(cache_dir: Path | None) -> int:
    from .data import Store
    from .fetch import Fetcher, Unavailable

    async def go() -> int:
        fetcher = Fetcher(cache_dir=cache_dir)
        store = Store(fetcher)
        try:
            signals = await store.signals()
            summaries = await store.summaries()
            affected = await store.affected()
        except Unavailable as exc:
            print(f"cve.cat is unavailable: {exc}")
            return 1
        finally:
            await fetcher.aclose()
        info = signals.describe(store.clock())
        print(f"cvecat-mcp {__version__}, user agent: {USER_AGENT}")
        print(f"cache: {fetcher.cache_dir}")
        print(f"signals index: {len(signals.rows)} records, built {info.get('generated_at')}")
        print(f"summaries index: {len(summaries.rows)} reviewed summaries")
        entries = sum(len(r.get("affected") or []) for r in affected.rows)
        print(f"affected-products index: {len(affected.rows)} records, {entries} entries, built {affected.generated_at}")
        if affected.generated_at != signals.generated_at:
            print("note: the affected and signals indexes come from different builds")
        if info.get("warning"):
            print(f"warning: {info['warning']}")
        print(f"requests made: {fetcher.requests_made}")
        return 0

    return asyncio.run(go())


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="cvecat-mcp",
        description="MCP server for cve.cat. With no options it serves MCP on stdio.",
    )
    parser.add_argument("--version", action="version", version=f"cvecat-mcp {__version__}")
    parser.add_argument("--cache-dir", type=Path, help="where to keep downloaded files (default: the user cache folder)")
    parser.add_argument("--check", action="store_true", help="fetch the indexes once, print what was found, and exit")
    args = parser.parse_args(argv)

    if args.check:
        sys.exit(_check(args.cache_dir))

    # stdout carries the protocol: log to stderr only.
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr, format="cvecat-mcp: %(levelname)s %(message)s")
    from .data import Store
    from .fetch import Fetcher
    from .server import build_server

    build_server(Store(Fetcher(cache_dir=args.cache_dir))).run("stdio")


if __name__ == "__main__":
    main()
