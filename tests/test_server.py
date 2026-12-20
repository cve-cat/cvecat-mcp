import pytest
from mcp.server.mcpserver.exceptions import ToolError

from cvecat_mcp.server import build_server

pytestmark = pytest.mark.anyio

TOOLS = {
    "check_vulnerabilities",
    "get_vulnerability",
    "recent_changes",
    "exploited_now",
    "search_summaries",
    "vendor_activity",
    "pulse_metric",
    "find_by_product",
}


async def test_tools_listed_read_only(store):
    server = build_server(store)
    listed = await server.list_tools()
    assert {t.name for t in listed} == TOOLS
    for t in listed:
        assert t.annotations.read_only_hint is True
        assert t.annotations.destructive_hint is False
        assert t.description


async def test_call_returns_structured_result(store):
    server = build_server(store)
    result = await server.call_tool("check_vulnerabilities", {"ids": ["CVE-2021-44228"]})
    assert not result.is_error
    assert result.structured_content["rows"][0]["id"] == "CVE-2021-44228"


async def test_unavailable_is_an_error_not_an_all_clear(store, site):
    site.down = True
    server = build_server(store)
    with pytest.raises(ToolError) as exc:
        await server.call_tool("check_vulnerabilities", {"ids": ["CVE-2021-44228"]})
    assert "not an all-clear" in str(exc.value)


async def test_input_error_message_reaches_model(store):
    server = build_server(store)
    with pytest.raises(ToolError) as exc:
        await server.call_tool("get_vulnerability", {"id": "nonsense id"})
    assert "is not a vulnerability ID" in str(exc.value)


async def test_bad_enum_rejected_by_schema(store):
    server = build_server(store)
    with pytest.raises(ToolError):
        await server.call_tool("check_vulnerabilities", {"ids": ["CVE-2021-44228"], "min_label": "hot"})
