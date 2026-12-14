"""Real keep-alive and isolation checks for local resource servers."""
import asyncio
import base64
import json
from types import SimpleNamespace

import httpx
import pytest

from magic_auth_client import (
    AccessDenied, MagicAuthClient, MagicAuthConfig, MCPPolicy, MCPResource,
    MCPServiceError, ResourceMetadata,
)

ISSUER = "https://issuer.example:9443"
RESOURCE = MCPResource(issuer=ISSUER, resource_id="test", secret="fixture")
AUDIENCE = "https://app.example/mcp"


@pytest.mark.parametrize("value", [
    "http://localhost:5000", "http://host.docker.internal:5021", "http://127.0.0.1:5000/",
    "http://10.0.0.7", "http://172.16.0.8:5021", "http://192.168.2.31:5021",
    "http://[::1]:5021", "http://[fd01::42]:5000",
])
def test_shared_provider_can_be_a_local_http_origin(value):
    config = MagicAuthConfig(base_url=value, local_mcp_issuer=ISSUER)
    assert config.validate_endpoint == value.rstrip("/") + "/auth/validate"
    assert config.local_mcp_issuer == ISSUER


@pytest.mark.parametrize("value", [
    "http://issuer.example", "https://issuer.example", "http://8.8.8.8:5000",
    "http://0.0.0.0", "http://169.254.169.254", "http://[fe80::1]", "http://[::]",
    "http://[fc00::1%eth0]", "http://10.0.0.0/8", "http://name@10.0.0.1",
    "http://127.0.0.1#fragment", "http://127.0.0.1/?query=1", "http://10.0.0.1:0",
    "http://10.0.0.7:65536", "http://localhost.attacker.example", "file://localhost",
    "10.1.2.3", "http://[::1]other.example", "http://127.0.0.1:5000/path",
])
def test_local_option_rejects_nonlocal_or_ambiguous_service_origins(value):
    with pytest.raises(ValueError):
        MagicAuthConfig(base_url=value, local_mcp_issuer=ISSUER)


def test_local_transport_preserves_the_public_issuer_requirement():
    with pytest.raises(ValueError, match="HTTPS origin"):
        MagicAuthConfig(base_url="http://127.0.0.1:5000", local_mcp_issuer="http://issuer.example")


@pytest.fixture
async def origin():
    state = SimpleNamespace(connections=0, calls=[], active=True)
    link = {"id": "binding", "profile": "review.v1", "revision": 2}

    async def respond(reader, writer):
        state.connections += 1
        try:
            while line := await reader.readline():
                method, path, _ = line.decode().split()
                headers = {}
                while (line := await reader.readline()) != b"\r\n":
                    if not line:
                        return
                    k, v = line.decode().split(":", 1)
                    headers[k.lower()] = v.strip()
                body = await reader.readexactly(int(headers.get("content-length", 0)))
                state.calls.append((method, path, headers, body))
                if path == "/auth/validate":
                    data = {"success": True, "valid": True}
                elif path == "/oauth/resource-bindings":
                    data = {"resource_id": "test", "bindings": [dict(link, client_id="connector")]}
                elif state.active:
                    data = dict(active=True, iss=ISSUER, aud=AUDIENCE, exp=4102444800,
                                project_hash="project", client_id="connector", sub="subject",
                                scope="mcp.access", binding=link)
                else:
                    data = {"active": False}
                payload = json.dumps(data).encode()
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                             b"Set-Cookie: ignored=1; Path=/\r\nContent-Length: "
                             + str(len(payload)).encode() + b"\r\n\r\n" + payload)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        state.address = "127.0.0.1:" + str(server.sockets[0].getsockname()[1])
        state.url = "http://" + state.address
        yield state


@pytest.mark.parametrize("borrowed", [False, True])
async def test_same_connection_isolates_credentials_and_rechecks_authorization(origin, monkeypatch, borrowed):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    config = MagicAuthConfig(base_url=origin.url + "/", local_mcp_issuer=ISSUER)
    pool = httpx.AsyncClient(base_url=origin.url, trust_env=False) if borrowed else None
    policy = MCPPolicy(ResourceMetadata(ISSUER, AUDIENCE), "project", frozenset({"review.v1"}))
    try:
        async with MagicAuthClient(config, http_client=pool) as client:
            assert (await client.validate(token="session")).valid
            identity = await client.verify_mcp_token("same", resource=RESOURCE, policy=policy)
            links = await client.list_mcp_bindings(resource=RESOURCE)
            assert identity.iss == ISSUER and links[0].id == identity.binding.id
            origin.active = False
            with pytest.raises(AccessDenied) as denied:
                await client.verify_mcp_token("same", resource=RESOURCE, policy=policy)
            assert (denied.value.status, denied.value.reason) == (401, "invalid_token")
            assert (await client.validate(token="session")).valid
            assert origin.connections == 1
            assert [(m, p, body) for m, p, _, body in origin.calls] == [
                ("GET", "/auth/validate", b""),
                ("POST", "/oauth/introspect", b"token=same"),
                ("POST", "/oauth/resource-bindings", b""),
                ("POST", "/oauth/introspect", b"token=same"),
                ("GET", "/auth/validate", b""),
            ]
            for _, path, headers, _ in origin.calls:
                assert "cookie" not in headers
                if path == "/auth/validate":
                    assert headers["host"] == origin.address
                    assert headers["authorization"] == "Bearer session"
                else:
                    assert headers["host"] == "issuer.example:9443"
                    assert headers["authorization"] == "Basic " + base64.b64encode(b"test:fixture").decode()
        assert client._client.is_closed is (not borrowed)
    finally:
        if pool is not None:
            await pool.aclose()


@pytest.mark.parametrize("failure", ["redirect", "timeout", "issuer"])
async def test_local_requests_cannot_be_redirected_or_retried_publicly(failure):
    requests = []

    def respond(request):
        requests.append(request)
        if failure == "timeout":
            raise httpx.ConnectTimeout("timeout")
        return httpx.Response(307, headers={"Location": ISSUER + "/oauth/introspect"})

    cfg = MagicAuthConfig(base_url="http://10.1.2.3:5021", local_mcp_issuer=ISSUER)
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond), trust_env=False,
                                 follow_redirects=True, headers={"X-Other": "unrelated"}) as pool:
        async with MagicAuthClient(cfg, http_client=pool) as client:
            resource = RESOURCE if failure != "issuer" else MCPResource(
                issuer="https://other.example", resource_id="other", secret="other"
            )
            with pytest.raises(MCPServiceError):
                await client.introspect_mcp_token("opaque", resource=resource)
    if failure == "issuer":
        assert not requests
    else:
        assert [str(r.url) for r in requests] == [cfg.base_url + "/oauth/introspect"]
        assert "x-other" not in requests[0].headers


async def test_borrowed_pool_cannot_inherit_proxies_in_local_mode():
    config = MagicAuthConfig(base_url="http://127.0.0.1:5021", local_mcp_issuer=ISSUER)
    async with httpx.AsyncClient(trust_env=True) as pool:
        with pytest.raises(ValueError, match="trust_env=False"):
            MagicAuthClient(config, http_client=pool)


async def test_http_does_not_require_a_tls_setting_but_https_still_requires_verification():
    targets = []

    def respond(request):
        targets.append(str(request.url))
        return httpx.Response(200, json={"active": False})

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond), trust_env=False) as pool:
        local = MagicAuthConfig(base_url="http://127.0.0.1:5021", local_mcp_issuer=ISSUER, verify_tls=False)
        async with MagicAuthClient(local, http_client=pool) as client:
            assert await client.introspect_mcp_token("opaque", resource=RESOURCE) is None
        secure = MagicAuthConfig(base_url="HTTPS://127.0.0.1", local_mcp_issuer=ISSUER, verify_tls=False)
        async with MagicAuthClient(secure, http_client=pool) as client:
            with pytest.raises(MCPServiceError, match="tls_required"):
                await client.introspect_mcp_token("opaque", resource=RESOURCE)
    assert targets == ["http://127.0.0.1:5021/oauth/introspect"]
