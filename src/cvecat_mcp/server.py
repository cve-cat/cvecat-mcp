"""The MCP server: tool definitions and descriptions. The work is in tools.py."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__, tools
from .data import Store
from .fetch import Fetcher, Unavailable

INSTRUCTIONS = """\
Answers from cve.cat (https://cve.cat), a public vulnerability site that
combines CISA KEV, ENISA's EU KEV, VulnCheck KEV, CISA SSVC, EPSS and
honeypot sightings, and publishes human-reviewed summaries.

How to read the data:
- Risk label (how much exploitation is known): Widespread and Active mean
  exploitation going on now: act on these first. Confirmed means an official
  listing or several independent reports, but no sign of exploitation now.
  Reported means public reports only, often a single source: treat it as
  weak evidence and say so.
- The cve.cat rating (critical/high/medium/low) is a reviewer's editorial
  judgment, not CVSS; it is often lower than CVSS.
- exploited_by names who reports exploitation. Credit VulnCheck KEV as
  "VulnCheck KEV".
- No signal for an ID means cve.cat knows of no exploitation, no KEV
  listing and no summary. It is not proof that the vulnerability is harmless.

When answering:
- Say when the data was built (generated_at) and give the record page URLs
  the tools return. Never build a cve.cat URL yourself: a page that does not
  exist is a 404, and many 404s get an address blocked. A null url means no
  page is known.
- Do not present your own wording as cve.cat's summary; quote or attribute.
- If a tool says cve.cat is unavailable, say nothing was checked. Never
  present that as "no signals found".
- Do not look up exploit or proof-of-concept code; this server leaves those
  links out on purpose.
- Prefer check_vulnerabilities for many IDs (one call, no per-ID requests);
  call get_vulnerability only for the few IDs worth explaining in depth.

Products, packages and versions:
- find_by_product answers "which exploited or signalled CVEs affect this
  product (and version)?"; check_vulnerabilities also reads SBOMs and
  package lists. Both cover only records with a cve.cat signal: no match
  is not an all-clear, and cve.cat is not a full vulnerability database.
- affected_status wording: "affected" is what a source states. Say
  "not in the affected ranges cve.cat lists" for not_in_listed_ranges, never
  "not affected". "unknown" means compare by hand; "versions_not_stated"
  means the source names the product without versions.
- Ranges come from the CVE record's CNA (for the Linux kernel, the kernel
  project) and from OSV, not from NVD.
- rpm, dpkg and apk packages are compared with upstream ranges. Distros
  backport fixes, so say a distro package may already be fixed and point to
  the distro's advisory.
- matched_via "name" is an exact name match without a package URL; check
  the vendor when the name is generic.
- Distro subpackages (openssh-server, openssl-libs) do not match by
  default. When a result has suffix_hint, or the user lists distro
  packages, you may set strip_suffixes; say that those rows matched with
  the suffix removed and that the subpackage may not ship the affected code.
"""

_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)

LabelArg = Literal["reported", "confirmed", "active", "widespread", "none"]
RatingArg = Literal["low", "medium", "high", "critical", "none"]


def build_server(store: Store | None = None) -> MCPServer:
    store = store or Store(Fetcher())
    server = MCPServer(
        name="cvecat",
        title="cve.cat",
        description="Exploitation signals, reviewed summaries and change tracking from cve.cat.",
        instructions=INSTRUCTIONS,
        website_url="https://cve.cat/",
        version=__version__,
    )

    async def run(coro: Any) -> dict[str, Any]:
        try:
            return await coro
        except Unavailable as exc:
            raise ToolError(
                f"cve.cat is unavailable ({exc}). Nothing was checked: this is not an all-clear. "
                "Try again in a few minutes."
            ) from exc
        except tools.InputError as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(title="Check vulnerabilities against cve.cat signals", annotations=_READ_ONLY)
    async def check_vulnerabilities(
        ids: Annotated[list[str] | None, Field(description="CVE or GHSA IDs to check.")] = None,
        text: Annotated[
            str | None,
            Field(description="Pasted scanner output, SBOM, package list or any text. Read finding by finding: "
                  "Snyk, Grype, Trivy and OSV-Scanner JSON and CycloneDX vulnerabilities. Packages matched "
                  "against cve.cat: CycloneDX components, SPDX packages, rpm -qa, dpkg -l, dpkg-query -W. For "
                  "anything else every CVE and GHSA ID in the text counts."),
        ] = None,
        path: Annotated[
            str | None,
            Field(description="A local file to read instead of pasting it (any format text accepts)."),
        ] = None,
        min_label: Annotated[
            LabelArg, Field(description="Lowest risk label that meets the criteria (default active).")
        ] = "active",
        kev: Annotated[bool, Field(description="A CISA KEV listing meets the criteria on its own.")] = True,
        min_rating: Annotated[
            RatingArg, Field(description="A cve.cat rating at or above this meets the criteria too.")
        ] = "none",
        include_no_signal: Annotated[
            bool, Field(description="Also return a row for each finding with no signal.")
        ] = False,
        include_out_of_range: Annotated[
            bool,
            Field(description="For packages: also return matches whose version is outside the stated ranges "
                  "or stated unaffected (left out and counted by default)."),
        ] = False,
        strip_suffixes: Annotated[
            bool,
            Field(description="Off by default. Also match package names with a distro subpackage suffix removed "
                  "(-server, -clients, -libs, -common, -devel, ...: openssh-server to openssh, openssl-libs to "
                  "openssl). Such rows are labelled; the subpackage may not ship the affected code."),
        ] = False,
        output: Annotated[
            Literal["json", "csv"], Field(description="csv returns one flat table, for spreadsheets or BI tools.")
        ] = "json",
        max_rows: Annotated[int, Field(description="Most rows to return.", ge=1, le=5000)] = 500,
    ) -> dict[str, Any]:
        """Which of these vulnerabilities or packages carry exploitation signals, ranked.

        Joins IDs, scanner output, SBOMs or package lists to cve.cat's indexes
        in a few requests, with no per-ID lookups, so it is safe for long
        lists. Where a package and version are known, affected_status and
        cvecat_fixed_in say whether the version is in the ranges a source
        states. Rows meeting the criteria come first, then by affected status,
        risk label, CISA KEV and risk score. Use this first for any list.
        """
        return await run(
            tools.check_vulnerabilities(
                store, ids=ids, text=text, path=path, min_label=min_label, kev=kev, min_rating=min_rating,
                include_no_signal=include_no_signal, include_out_of_range=include_out_of_range,
                strip_suffixes=strip_suffixes, output=output, max_rows=max_rows,
            )
        )

    @server.tool(title="Find signalled vulnerabilities by product", annotations=_READ_ONLY)
    async def find_by_product(
        product: Annotated[
            str | None, Field(description="Product or package name, such as sudo, Linux, django or log4j-core.")
        ] = None,
        vendor: Annotated[
            str | None,
            Field(description="Vendor, to narrow a product name; on its own, lists every signalled record "
                  "of that vendor."),
        ] = None,
        version: Annotated[
            str | None,
            Field(description="Version to check, such as 1.8.20p2 or 5.10.230. Leave out to list all records "
                  "for the product, of any age."),
        ] = None,
        purl: Annotated[
            str | None, Field(description="A package URL instead of product, such as pkg:pypi/django@4.2.1.")
        ] = None,
        ecosystem: Annotated[
            str | None, Field(description="Package ecosystem to narrow name matches (PyPI, npm, Maven, Go, ...).")
        ] = None,
        min_label: Annotated[
            LabelArg, Field(description="Lowest risk label that meets the criteria (default active).")
        ] = "active",
        kev: Annotated[bool, Field(description="A CISA KEV listing meets the criteria on its own.")] = True,
        min_rating: Annotated[
            RatingArg, Field(description="A cve.cat rating at or above this meets the criteria too.")
        ] = "none",
        only_meeting_criteria: Annotated[
            bool, Field(description="Return only rows that meet the criteria (for example, KEV entries only).")
        ] = False,
        include_out_of_range: Annotated[
            bool,
            Field(description="Also list records whose stated ranges leave this version out, or that state it "
                  "unaffected (counted by default)."),
        ] = False,
        strip_suffixes: Annotated[
            bool,
            Field(description="Off by default. Also match package names with a distro subpackage suffix removed "
                  "(-server, -clients, -libs, -common, -devel, ...: openssh-server to openssh, openssl-libs to "
                  "openssl). Such rows are labelled; the subpackage may not ship the affected code."),
        ] = False,
        output: Annotated[
            Literal["json", "csv"], Field(description="csv returns one flat table, for spreadsheets or BI tools.")
        ] = "json",
        max_rows: Annotated[int, Field(description="Most rows to return.", ge=1, le=5000)] = 500,
    ) -> dict[str, Any]:
        """Which signalled CVEs affect this product, and is this version affected.

        Reads cve.cat's affected-products index (ranges as the CNA or OSV
        states them, not NVD's) for every record with a cve.cat signal. Each
        row has the affected status for the version, the fixed version where
        stated, the ranges, the risk label, CISA KEV date and record link. With
        no version, lists every signalled record for the product, of any age.
        Names match exactly (case and punctuation ignored); with no match,
        returns candidate names to try.
        """
        return await run(
            tools.find_by_product(
                store, product=product, vendor=vendor, version=version, purl=purl, ecosystem=ecosystem,
                min_label=min_label, kev=kev, min_rating=min_rating, only_meeting_criteria=only_meeting_criteria,
                include_out_of_range=include_out_of_range, strip_suffixes=strip_suffixes, output=output,
                max_rows=max_rows,
            )
        )

    @server.tool(title="Get one vulnerability from cve.cat", annotations=_READ_ONLY)
    async def get_vulnerability(
        id: Annotated[str, Field(description="One CVE, GHSA or other vulnerability ID.")],
    ) -> dict[str, Any]:
        """Everything cve.cat has on one vulnerability.

        The reviewed summary when there is one (rating, what to do, workarounds,
        detection, sources), who reports exploitation and since when, risk
        score and label, EPSS, CVSS, affected products with version ranges, and
        references. Public
        exploit code is reported as counts only, never linked. IDs that are in
        neither cve.cat index are looked up sparingly (a few per session).
        """
        return await run(tools.get_vulnerability(store, id))

    @server.tool(title="Recent changes on cve.cat", annotations=_READ_ONLY)
    async def recent_changes(
        days: Annotated[int, Field(description="How many days back, 1 to 30.", ge=1, le=30)] = 7,
        kinds: Annotated[
            list[Literal["kev", "tier", "epss", "risk"]] | None,
            Field(description="Only these kinds: kev (added to CISA KEV), tier (risk label rose), "
                  "epss (EPSS jumped), risk (risk score rose)."),
        ] = None,
        ids: Annotated[list[str] | None, Field(description="Only changes to these IDs.")] = None,
        min_rating: Annotated[
            RatingArg, Field(description="Only records with a cve.cat summary rated at least this.")
        ] = "none",
        limit: Annotated[int, Field(ge=1, le=1000)] = 100,
    ) -> dict[str, Any]:
        """What moved recently: CISA KEV additions, risk labels rising, EPSS jumps, risk jumps.

        From cve.cat's change log, which only records strong upward signals.
        Each row has the change and where the record stands now.
        """
        return await run(
            tools.recent_changes(store, days=days, kinds=kinds, ids=ids, min_rating=min_rating, limit=limit)
        )

    @server.tool(title="Recently exploited vulnerabilities", annotations=_READ_ONLY)
    async def exploited_now(
        window_days: Annotated[Literal[30, 90, 180], Field(description="30, 90 or 180 days.")] = 30,
        vendor: Annotated[str | None, Field(description="Only this vendor or product (substring).")] = None,
        min_label: Annotated[LabelArg, Field(description="Only rows at or above this risk label.")] = "none",
        limit: Annotated[int, Field(ge=1, le=500)] = 50,
    ) -> dict[str, Any]:
        """Vulnerabilities first reported exploited in the last 30, 90 or 180 days.

        From cve.cat Pulse: each row says which sources report it and when,
        how many independent kinds of evidence back it, and its risk label now.
        """
        return await run(
            tools.exploited_now(store, window_days=window_days, vendor=vendor, min_label=min_label, limit=limit)
        )

    @server.tool(title="Search cve.cat summaries", annotations=_READ_ONLY)
    async def search_summaries(
        query: Annotated[
            str | None, Field(description="Words to find in the ID, headline, products or summary.")
        ] = None,
        rating: Annotated[RatingArg, Field(description="Only summaries rated at least this.")] = "none",
        exploited: Annotated[bool | None, Field(description="Only exploited (true) or not (false).")] = None,
        kev: Annotated[bool | None, Field(description="Only in CISA KEV (true) or not (false).")] = None,
        min_label: Annotated[LabelArg, Field(description="Only at or above this risk label.")] = "none",
        limit: Annotated[int, Field(ge=1, le=200)] = 20,
    ) -> dict[str, Any]:
        """Search cve.cat's human-reviewed summaries by product, vendor or words.

        With no query, lists the most recently reviewed summaries. Only
        records with a published summary are searched.
        """
        return await run(
            tools.search_summaries(
                store, query=query, rating=rating, exploited=exploited, kev=kev, min_label=min_label, limit=limit
            )
        )

    @server.tool(title="Vendor activity on cve.cat", annotations=_READ_ONLY)
    async def vendor_activity(
        vendor: Annotated[str, Field(description="Vendor name or slug, such as microsoft or Fortinet.")],
        limit: Annotated[int, Field(ge=1, le=30)] = 30,
    ) -> dict[str, Any]:
        """One vendor's recent activity: new records, approved summaries and changes.

        Each entry is joined to where the record stands now. Also gives the
        vendor's record, exploited and KEV counts, and its Atom feed.
        """
        return await run(tools.vendor_activity(store, vendor=vendor, limit=limit))

    @server.tool(title="cve.cat Pulse metric", annotations=_READ_ONLY)
    async def pulse_metric(
        metric: Annotated[str | None, Field(description="Metric id; leave out to list them all.")] = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 50,
    ) -> dict[str, Any]:
        """A cve.cat Pulse metric: its summary, method and rows.

        Pulse measures exploitation and severity across all records: who
        reports exploitation first, time to exploitation, CVSS inflation by
        CNA, rating share and more. Call with no metric to list them.
        """
        return await run(tools.pulse_metric(store, metric=metric, limit=limit))

    return server
