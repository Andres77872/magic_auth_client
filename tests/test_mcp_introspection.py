import base64
from urllib.parse import parse_qs

import httpx
import pytest

from magic_auth_client import AuthTransportError, MagicAuthClient, MagicAuthConfig, MCPResource

SERVICE = MCPResource(issuer="https://issuer.example", resource_id="rs_test", secret="test-introspection-key")
ACTIVE = dict(active=True, iss=SERVICE.issuer, sub="user", aud="https://service.example/admin/mcp",
              client_id="app_client", project_hash="project", scope="mcp.access", exp=1900000000)


async def test_introspection_uses_only_service_credentials():
    def handle(request):
        assert str(request.url) == SERVICE.issuer + "/oauth/introspect"
        assert request.method == "POST" and parse_qs(request.content.decode()) == {"token": ["opaque"]}
        assert request.headers["authorization"] == "Basic " + base64.b64encode(b"rs_test:test-introspection-key").decode()
        assert "cookie" not in request.headers and "x-unrelated" not in request.headers
        return httpx.Response(200, json={**ACTIVE, "user_type": "admin"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle), headers={"X-Unrelated": "extra"},
                                params={"a": "extra"}, follow_redirects=True) as http:
        identity = await MagicAuthClient(http_client=http).introspect_mcp_token("opaque", resource=SERVICE)
    assert identity.user_type == "admin" and identity.project_hash == "project"
    assert "test-introspection-key" not in repr(SERVICE) + SERVICE.model_dump_json()


@pytest.mark.parametrize("payload", [ACTIVE, {"active": False}])
async def test_external_profile_and_inactive(make_client, payload):
    client = make_client(lambda _: httpx.Response(200, json=payload))
    identity = await client.introspect_mcp_token("opaque", resource=SERVICE)
    assert identity.user_type is None if payload["active"] else identity is None


@pytest.mark.parametrize("status, body", [(401, {}), (503, {}), (302, {}), (200, {"active": 1}),
                                          (200, {**ACTIVE, "exp": True}), (200, {"active": True})])
async def test_invalid_service_response_is_unavailable(make_client, status, body):
    client = make_client(lambda _: httpx.Response(status, json={**body, "detail": "opaque"},
                                                        headers={"Location": "https://other.example"}))
    with pytest.raises(AuthTransportError) as failure:
        await client.introspect_mcp_token("opaque", resource=SERVICE)
    assert "opaque" not in repr(failure.value) and failure.value.cause is None


@pytest.mark.parametrize("issuer", ["http://issuer.example", "https://name@issuer.example", "https://issuer.example/x"])
def test_introspection_requires_an_https_origin(issuer):
    with pytest.raises(ValueError):
        MCPResource(issuer=issuer, resource_id="rs_test", secret="test")


async def test_optional_recent_session_authentication_check(make_client):
    def handle(request):
        assert request.headers["authorization"] == "Bearer session"
        assert request.url.params.get("include_recent_auth") == "true"
        return httpx.Response(200, json={"success": True, "valid": True, "session": {"recent_auth": False}})

    result = await make_client(handle).validate(token="session", include_recent_auth=True)
    assert result.valid and result.session["recent_auth"] is False


async def test_mcp_rejects_unverified_transport_before_sending_service_credentials():
    def never(request):
        raise AssertionError("Unexpected network request")

    async with httpx.AsyncClient(transport=httpx.MockTransport(never)) as http:
        client = MagicAuthClient(MagicAuthConfig(verify_tls=False), http_client=http)
        with pytest.raises(AuthTransportError):
            await client.introspect_mcp_token("opaque", resource=SERVICE)


async def test_mcp_does_not_accept_ambiguous_json_or_unbounded_client_timeouts():
    def handle(request):
        assert request.extensions["timeout"]["read"] == 3
        return httpx.Response(200, content=b'{"active":true,"active":false}')

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle), timeout=None) as http:
        client = MagicAuthClient(MagicAuthConfig(timeout_seconds=3), http_client=http)
        with pytest.raises(AuthTransportError):
            await client.introspect_mcp_token("opaque", resource=SERVICE)
