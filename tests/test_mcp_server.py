"""Conformance tests for one or more resources in a single process."""

import asyncio
import logging

import httpx
import pytest

pytest.importorskip("mcp")
from magic_auth_client import AccessDenied, ResourceMetadata
from magic_auth_client.mcp_server import (
    ResourceBoundary,
    RpcError,
    ToolContext,
    ToolServer,
    credential,
    denial,
    serve,
    tool_result,
)
from starlette.applications import Starlette
from starlette.routing import Route

VERSION = "2026-07-28"
META = {
    "io.modelcontextprotocol/protocolVersion": VERSION,
    "io.modelcontextprotocol/clientCapabilities": {},
}
CHANGE = {"name": "echo", "arguments": {}}
BASE = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": CHANGE}
API = ResourceMetadata("https://login.test", "https://api.test/a/mcp")
AUTH = {"authorization": "Bearer token"}


@pytest.fixture
async def client():
    log = []

    def endpoint(name):
        async def listing(actor, request):
            await asyncio.sleep(0)
            return [{"name": name, "inputSchema": {"type": "object"}}]

        async def invoke(params, actor, request):
            if params["name"] != name:
                raise RpcError(-32602, "Unknown tool")
            await asyncio.sleep(0)
            log.append((name, actor))
            return tool_result({"name": name, "actor": actor})

        server = ToolServer({"name": name, "version": "1"}, "", listing, invoke, 1024)

        async def route(request):
            try:
                return await serve(server, request, credential(request))
            except AccessDenied as exc:
                return denial(API, exc)

        return route

    app = Starlette(
        routes=[
            Route("/a/mcp", endpoint("echo"), methods=["POST"]),
            Route("/b/mcp", endpoint("other"), methods=["POST"]),
        ]
    )
    for path in ("a", "b"):
        metadata = ResourceMetadata(API.issuer, f"{API.origin}/{path}/mcp")
        app.add_middleware(
            ResourceBoundary, resource_path=metadata.path, resolve=lambda scope, m=metadata: (m, ())
        )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=API.origin) as http:
        yield http, log


def test_each_resource_registers_one_redaction_policy_including_denials(monkeypatch):
    logger = logging.getLogger("uvicorn.access")
    monkeypatch.setattr(logger, "filters", [])
    for _ in range(2):
        ResourceBoundary(
            Starlette(), resource_path=API.path, resolve=lambda scope: None,
            review_paths=("/review",), redact_paths=("/public",),
        )
    assert len(logger.filters) == 1
    for path in (API.path, API.metadata_path, "/review/id", "/public"):
        args = ("ip", "POST", path + "?access_token=example", "1.1", 400)
        record = logger.makeRecord(logger.name, logging.INFO, "", 0, "%s %s %s %s %s", args, None)
        assert logger.filter(record)
        assert record.args[2] == path
        assert "example" not in record.getMessage()


async def test_two_resources_are_isolated_even_on_concurrent_calls(client):
    http, log = client
    requests = [("a", "echo"), ("b", "other")] * 4
    responses = await asyncio.gather(
        *[
            http.post(
                f"/{path}/mcp",
                headers={"authorization": f"Bearer t{i}"},
                json={**BASE, "params": {"name": name}},
            )
            for i, (path, name) in enumerate(requests)
        ]
    )
    for i, response in enumerate(responses):
        assert response.json()["result"]["structuredContent"] == {
            "name": requests[i][1],
            "actor": f"t{i}",
        }
        assert response.headers["cache-control"] == "no-store"
    assert len(log) == len(requests)
    denied = await http.post("/b/mcp", headers=AUTH, json=BASE)
    assert denied.json()["error"]["code"] == -32602 and len(log) == len(requests)


async def test_boundary(client):
    http, log = client
    assert (await http.post("/a/mcp/", json=BASE)).status_code == 404
    missing = await http.post("/a/mcp", json=BASE)
    assert missing.status_code == 401 and missing.headers["www-authenticate"] == API.challenge()
    assert (await http.post("/a/mcp?token=bad", json=BASE, headers=AUTH)).status_code == 400
    assert (await http.post("/a/mcp", json=BASE, headers=list(AUTH.items()) * 2)).status_code == 400
    for header in ({"host": "other.test"}, {"origin": "https://other.test"}):
        assert (await http.post("/a/mcp", json=BASE, headers={**AUTH, **header})).status_code == 403
    assert not log


@pytest.mark.parametrize(
    "header, body, status",
    [
        ({}, b'{"id":1,"id":2}', 400),
        ({}, b'{"a":NaN}', 400),
        ({}, b'{"a":1e999}', 400),
        ({}, b'{"a":"\\uD800"}', 400),
        ({}, b"[]", 400),
        ({}, b"x" * 1025, 413),
        ({"accept": "text/plain"}, b"{}", 406),
        ({"content-type": "text/plain"}, b"{}", 415),
        ({}, b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo"}}', 202),
    ],
)
async def test_invalid_messages_never_dispatch(client, header, body, status):
    http, log = client
    response = await http.post(
        "/a/mcp", content=body, headers={**AUTH, "content-type": "application/json", **header}
    )
    assert response.status_code == status and not log


@pytest.mark.parametrize("method", ["initialize", "ping", "tools/list", "tools/call"])
async def test_handshake_protocol(client, method):
    http, _ = client
    params = (
        {"protocolVersion": "2025-11-25"}
        if method == "initialize"
        else CHANGE
        if method == "tools/call"
        else {}
    )
    response = await http.post("/a/mcp", json={**BASE, "method": method, "params": params}, headers=AUTH)
    assert "result" in response.json() and "resultType" not in response.json()["result"]


@pytest.mark.parametrize("method", ["server/discover", "tools/list", "tools/call"])
async def test_modern_protocol_without_optional_client_info(client, method):
    http, _ = client
    headers = {**AUTH, "mcp-protocol-version": VERSION, "mcp-method": method}
    params = {"_meta": META}
    if method == "tools/call":
        params.update(CHANGE)
        headers["mcp-name"] = "=?base64?ZWNobw==?="
    reply = await http.post("/a/mcp", json={**BASE, "method": method, "params": params}, headers=headers)
    data = reply.json()["result"]
    assert data["resultType"] == "complete"
    if method != "tools/call":
        assert data["cacheScope"] == "private" and data["ttlMs"] == 0
    assert data["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "echo"


@pytest.mark.parametrize(
    "header, value, code",
    [
        ("mcp-method", "unknown", -32020),
        ("mcp-name", "wrong", -32020),
        ("mcp-protocol-version", "2099-01-01", -32022),
    ],
)
async def test_header_mismatch(client, header, value, code):
    http, log = client
    headers = {**AUTH, "mcp-protocol-version": VERSION, "mcp-method": "tools/call", "mcp-name": "echo"}
    headers[header] = value
    reply = await http.post(
        "/a/mcp", json={**BASE, "params": {**CHANGE, "_meta": META}}, headers=headers
    )
    assert reply.status_code == 400 and reply.json()["error"]["code"] == code and not log


async def test_context_is_explicit_and_telemetry_cannot_retry_an_effect(caplog):
    events, effects = [], []

    def observe(event):
        events.append(event)
        raise RuntimeError("sensitive failure")

    async def listing(actor, context):
        return []

    async def action(params, actor, context):
        assert isinstance(context, ToolContext) and not hasattr(context, "headers")
        assert context.dependencies == "permitted"
        assert await context.revalidate() == actor
        effects.append(params["name"])
        return tool_result({"saved": True})

    server = ToolServer({"name": "example", "version": "1"}, "", listing, action, 2048, observer=observe)

    async def route(request):
        async def validate():
            return "reader"

        return await serve(
            server, request, "reader", context=ToolContext(dependencies="permitted", revalidate=validate)
        )

    app = Starlette(routes=[Route("/mcp", route, methods=["POST"])])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=API.origin) as http:
        response = await http.post(
            "/mcp", headers={"authorization": "Bearer sensitive-token"}, json=BASE
        )
        malformed = await http.post("/mcp", json={**BASE, "method": "untrusted-secret-name"})
    assert response.status_code == 200 and effects == ["echo"]
    assert events[0].request_id == response.headers["X-Request-ID"] and events[0].outcome == "success"
    assert events[1].request_id == malformed.headers["X-Request-ID"] and events[1].outcome == "rejected"
    assert len(events) == 2 and events[1].operation == "transport"
    for sensitive in ["sensitive-token", "reader", "sensitive failure", "untrusted-secret-name"]:
        assert sensitive not in repr(events)
    assert "sensitive failure" not in caplog.text


# Regression matrix shared by the resource adapters. The application chooses
# whether to expose GET streams and how to deny unavailable internal tools.
@pytest.mark.parametrize("case,method,status,error", [
    ("full", "initialize", 200, None),
    ("minimal", "initialize", 200, None),
    ("older", "initialize", 200, None),
    ("notify", "notifications/initialized", 202, None),
    ("listing", "tools/list", 200, None),
    ("ping", "ping", 200, None),
    ("unknown", "diagnostics/unknown", 200, -32601),
    ("cursor", "tools/list", 400, -32602),
    ("get", "tools/list", 405, None),
])
async def test_handshake_matrix(client, case, method, status, error):
    http, log = client
    headers = dict(AUTH)
    version = "2024-11-05" if case == "older" else "2025-11-25"
    params = {}
    if method == "initialize":
        params["protocolVersion"] = version
        if case != "minimal":
            params.update(clientInfo={"name": "client", "version": "1"}, capabilities={})
    else:
        headers["MCP-Protocol-Version"] = version
    if case == "cursor":
        params["cursor"] = "page"
    body = {**BASE, "method": method, "params": params}
    if case == "notify":
        del body["id"]
    response = await http.request("GET" if case == "get" else "POST", API.path, json=body, headers=headers)
    assert response.status_code == status and not log
    if error is not None:
        assert response.json()["error"]["code"] == error
    elif status == 200:
        result = response.json()["result"]
        assert "resultType" not in result
        if method == "initialize":
            assert result["protocolVersion"] == version


@pytest.mark.parametrize("case,method,status,error", [
    ("discover", "server/discover", 200, None),
    ("ping", "ping", 404, -32601),
    ("listing", "tools/list", 200, None),
    ("cursor", "tools/list", 400, -32602),
    ("no-info", "tools/list", 200, None),
    ("no-capabilities", "tools/list", 400, -32602),
    ("unknown", "diagnostics/unknown", 404, -32601),
    ("mismatch", "tools/list", 400, -32020),
    ("version", "tools/list", 400, -32022),
    ("unexpected-name", "tools/list", 400, -32020),
    ("accept", "tools/list", 406, -32600),
    ("media-type", "tools/list", 415, -32600),
    ("hidden", "tools/call", 200, -32602),
    ("encoded", "tools/call", 200, -32602),
    ("notify", "tools/list", 202, None),
    ("missing-method", "tools/list", 400, -32020),
])
async def test_stateless_matrix(client, case, method, status, error):
    http, log = client
    version = "2099-01-01" if case == "version" else VERSION
    meta = {**META, "io.modelcontextprotocol/protocolVersion": version}
    if case != "no-info":
        meta["io.modelcontextprotocol/clientInfo"] = {"name": "client", "version": "1"}
    if case == "no-capabilities":
        del meta["io.modelcontextprotocol/clientCapabilities"]
    params = {"_meta": meta}
    headers = {**AUTH, "mcp-protocol-version": version, "mcp-method": method}
    if case == "cursor":
        params["cursor"] = "page"
    if method == "tools/call":
        params.update(name="hidden", arguments={})
        headers["mcp-name"] = "=?base64?aGlkZGVu?=" if case == "encoded" else "hidden"
    headers.update({
        "mismatch": {"mcp-method": "initialize"}, "unexpected-name": {"mcp-name": "extra"},
        "accept": {"accept": "text/plain"}, "media-type": {"content-type": "text/plain"},
    }.get(case, {}))
    if case == "missing-method":
        del headers["mcp-method"]
    body = {**BASE, "method": method, "params": params}
    if case == "notify":
        del body["id"]
    response = await http.post(API.path, json=body, headers=headers)
    assert response.status_code == status and not log
    assert response.headers["cache-control"] == "no-store"
    if error is not None:
        detail = response.json()["error"]
        assert detail["code"] == error
        if case == "version":
            assert set(detail["data"]) == {"requested", "supported"}
    elif status == 200:
        result = response.json()["result"]
        assert result["cacheScope"] == "private" and result["ttlMs"] == 0
