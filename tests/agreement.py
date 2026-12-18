"""Check that cvecat-mcp and the Signals by cve.cat Action agree.

Run by .github/workflows/signals.yml (not by pytest). Usage:

    python tests/agreement.py CACHE_DIR FILE [FILE ...]
        Runs check_vulnerabilities on each file with the default criteria
        (the Action's defaults too), using the live signals index cached in
        CACHE_DIR, and prints two lines: the path of that cached index (to
        hand to the Action as signals-file, so both read the same data) and
        the IDs that meet the criteria, sorted, space separated.

    python tests/agreement.py --compare "MCP IDS" "ACTION IDS"
        Exits 1, listing the differences, unless both hold the same IDs.

Rows matched through an alias (a GHSA ID that cve.cat lists on a CVE's
summary) are left out: cvecat-mcp resolves those and the Action does not.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from cvecat_mcp import tools
from cvecat_mcp.data import Store
from cvecat_mcp.fetch import Fetcher


async def meeting_ids(cache_dir: Path, files: list[str]) -> tuple[Path, list[str]]:
    fetcher = Fetcher(cache_dir=cache_dir)
    store = Store(fetcher)
    found: set[str] = set()
    try:
        for f in files:
            result = await tools.check_vulnerabilities(store, path=f, max_rows=5000)
            found |= {r["id"] for r in result["rows"] if r["meets_criteria"] and not r.get("matched_via")}
    finally:
        await fetcher.aclose()
    body, _meta = fetcher._files("v1/signals.json")
    return body, sorted(found)


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "--compare":
        mcp, action = set(argv[1].split()), set(argv[2].split())
        if mcp == action:
            print(f"agree on {len(mcp)} IDs: {' '.join(sorted(mcp)) or '(none)'}")
            return 0
        print(f"only cvecat-mcp: {' '.join(sorted(mcp - action)) or '-'}")
        print(f"only the Action: {' '.join(sorted(action - mcp)) or '-'}")
        return 1
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    signals, ids = asyncio.run(meeting_ids(Path(argv[0]), argv[1:]))
    print(signals)
    print(" ".join(ids))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
