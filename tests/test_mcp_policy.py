import importlib.util
import logging
import subprocess
import sys

import httpx
import pytest
from magic_auth_client import (
    AccessDenied,
    MagicAuthClient,
    MagicAuthConfig,
    MCPIdentity,
    MCPPolicy,
    MCPResource,
    MCPServiceError,
    ResourceMetadata,
)
from magic_auth_client.mcp import ProtocolAccessLogFilter
from magic_auth_client.signing import Signer

META = ResourceMetadata("https://issuer.example", "https://service.example/a/mcp")
SERVICE = MCPResource(issuer=META.issuer, resource_id="test", secret="server-only")
POLICY = MCPPolicy(META, "p", frozenset({"reviewed.v1"}), frozenset({"operator"}), clock=lambda: 5)
LINK = dict(id="l1", revision=1, profile="reviewed.v1")
ACTIVE = dict(
    active=True,
    iss=META.issuer,
    aud=META.audience,
    scope="mcp.access",
    exp=6,
    client_id="c",
    project_hash="p",
    sub="u",
    user_type="operator",
    binding=LINK,
)


@pytest.mark.parametrize("path,redact", [
    ("/oauth/authorize", True),
    ("/oauth/authorize/", True),
    ("/oauth/authorize-other", False),
    ("/approvals", True),
    ("/approvals/pending", True),
    ("/approvals-old/pending", False),
    ("/unrelated", False),
])
def test_access_log_redaction_preserves_other_routes_and_status(path, redact):
    guard = ProtocolAccessLogFilter(frozenset({"/oauth/authorize"}), frozenset({"/approvals"}))
    target = path + "?code=example&state=private"
    args = ("address", "GET", target, "1.1", 400)
    record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, "%s %s %s %s %s", args, None)
    assert guard.filter(record)
    assert record.args == ("address", "GET", path if redact else target, "1.1", 400)
    assert guard.filter(logging.LogRecord("other", logging.INFO, "", 0, "message", (), None))


def test_import_is_lightweight():
    assert importlib.util.find_spec("magic_auth_client")
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, magic_auth_client; "
            "assert not {'mcp', 'starlette', 'fastapi'} & sys.modules.keys()",
        ],
        check=True,
    )


@pytest.mark.parametrize(
    ("fields", "status"),
    [
        ({"exp": 5}, 401),
        ({"iss": "other"}, 401),
        ({"aud": "other"}, 401),
        ({"scope": "mcp.accessible"}, 403),
        ({"project_hash": "other"}, 403),
        ({"user_type": None}, 403),
        ({"binding": None}, 403),
        ({"binding": {**LINK, "profile": "future"}}, 403),
    ],
)
async def test_policy_rejects_by_default(make_client, fields, status):
    client = make_client(lambda request: httpx.Response(200, json={**ACTIVE, **fields}))
    with pytest.raises(AccessDenied) as denied:
        await client.verify_mcp_token("opaque", resource=SERVICE, policy=POLICY)
    assert denied.value.status == status


@pytest.mark.parametrize("part", ["/mcp/", "/a/../b", "/mcp?x", "/mcp#x", "//a", "/a%0a"])
def test_unsafe_resource(part):
    with pytest.raises(ValueError):
        ResourceMetadata(META.issuer, META.origin + part)


def test_shared_legacy_restriction_does_not_replace_client_identity():
    data = {**ACTIVE, "binding": {**LINK, "legacy_key": "old", "legacy_shared": True}}
    identity = POLICY.verify(MCPIdentity.model_validate(data))
    assert identity.client_id == "c"
    assert identity.binding.legacy_key == "old" and identity.binding.legacy_shared


def test_offline_identity_and_metadata():
    assert POLICY.verify(MCPIdentity.model_validate(ACTIVE)).binding.id == LINK["id"]
    assert META.document()["resource"] == META.audience
    assert META.origin + "/.well-known/oauth-protected-resource/a/mcp" in META.challenge("invalid_token")
    assert "server-only" not in repr(SERVICE)


GEMINI = "https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-" + "a" * 24


@pytest.mark.parametrize("identifier", [GEMINI, "x" * 100, "x" * 101, "x" * 255])
async def test_client_identifier_round_trips_in_both_projections(make_client, identifier):
    def reply(request):
        if request.url.path == "/oauth/introspect":
            return httpx.Response(200, json={**ACTIVE, "client_id": identifier})
        return httpx.Response(200, json={"resource_id": "test", "bindings": [
            {**LINK, "client_id": identifier}, {**LINK, "id": "l2", "client_id": "existing"},
        ]})

    client = make_client(reply)
    identity = await client.verify_mcp_token("opaque", resource=SERVICE, policy=POLICY)
    links = await client.list_mcp_bindings(resource=SERVICE)
    assert identity.client_id == links[0].client_id == identifier
    assert links[1].client_id == "existing"


@pytest.mark.parametrize("identifier", ["x" * 256, "x y", "x\n", "é", ""])
async def test_invalid_client_identifier_fails_closed_in_both_projections(make_client, identifier):
    def reply(request):
        if request.url.path == "/oauth/introspect":
            return httpx.Response(200, json={**ACTIVE, "client_id": identifier})
        return httpx.Response(200, json={"resource_id": "test", "bindings": [{**LINK, "client_id": identifier}]})

    client = make_client(reply)
    with pytest.raises(MCPServiceError):
        await client.verify_mcp_token("opaque", resource=SERVICE, policy=POLICY)
    with pytest.raises(MCPServiceError):
        await client.list_mcp_bindings(resource=SERVICE)


async def test_service_credentials_are_resource_scoped_and_cookie_free():
    def handle(request):
        assert "cookie" not in request.headers
        if request.url.path == "/oauth/resource-bindings":
            assert request.content == b""
            return httpx.Response(
                200, json={"resource_id": "test", "bindings": [{**LINK, "client_id": "c"}]}
            )
        return httpx.Response(200, json=ACTIVE, headers={"Set-Cookie": "unsafe=value; Path=/"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as http:
        async with MagicAuthClient(http_client=http) as client:
            identity = await client.verify_mcp_token("opaque", resource=SERVICE, policy=POLICY)
            links = await client.list_mcp_bindings(resource=SERVICE)
            assert links[0].id == identity.binding.id and links[0].client_id == identity.client_id
        assert not http.is_closed and not http.cookies


@pytest.mark.parametrize(
    "status, reason",
    [
        (401, "invalid_resource_credentials"),
        (429, "issuer_rate_limited"),
        (503, "temporarily_unavailable"),
    ],
)
async def test_upstream_errors_are_not_user_challenges(make_client, status, reason):
    client = make_client(lambda request: httpx.Response(status, text="private"))
    with pytest.raises(MCPServiceError) as failure:
        await client.verify_mcp_token("opaque", resource=SERVICE, policy=POLICY)
    assert failure.value.reason == reason and "private" not in str(failure.value)


@pytest.mark.parametrize(
    "body",
    [
        {"resource_id": "other", "bindings": []},
        {"resource_id": "test", "bindings": [{**LINK, "client_id": "c"}] * 2},
        {"resource_id": "test", "bindings": [{**LINK, "client_id": "c", "revision": True}]},
        {"resource_id": "test", "bindings": [{**LINK, "client_id": "c", "secret": "private"}]},
        {"resource_id": "test", "bindings": [{**LINK, "client_id": "c", "legacy_shared": True}]},
    ],
)
async def test_ambiguous_links_fail_closed(make_client, body):
    client = make_client(lambda request: httpx.Response(200, json=body))
    with pytest.raises(MCPServiceError):
        await client.list_mcp_bindings(resource=SERVICE)


def test_cursors_bind_purpose_context_namespace_and_key():
    signer = Signer(b"x" * 32, ("a",))
    value = signer.cursor(["user", 1], "p.2")
    assert signer.open_cursor(["user", 1], value) == "p.2"
    assert signer.digest("a", 1) != signer.digest("b", 1)
    for other, context, candidate in [
        (signer, ["user", 2], value),
        (signer, ["user", 1], value + "."),
        (Signer(b"y" * 32, ("a",)), ["user", 1], value),
        (Signer(b"x" * 32, ("b",)), ["user", 1], value),
    ]:
        with pytest.raises(ValueError):
            other.open_cursor(context, candidate)


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
async def test_no_unbounded_introspection(make_client, timeout):
    client = make_client(
        lambda _: pytest.fail("Unexpected request"), config=MagicAuthConfig(timeout_seconds=timeout)
    )
    with pytest.raises(MCPServiceError, match="invalid_timeout"):
        await client.introspect_mcp_token("opaque", resource=SERVICE)


async def test_stream_limit_closes_early(make_client):
    class Oversized(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            yield b" " * 65536
            yield b" "
            pytest.fail("Read past the response budget")

        async def aclose(self):
            self.closed = True

    body = Oversized()
    client = make_client(lambda _: httpx.Response(200, stream=body))
    with pytest.raises(MCPServiceError):
        await client.introspect_mcp_token("opaque", resource=SERVICE)
    assert body.closed
