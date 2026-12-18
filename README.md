# magic_auth_client

Async, framework-agnostic Python client for the **magic auth** provider (`api.auth`).
It owns all communication with the auth service: HTTP calls, typed request/response
models, and a typed exception hierarchy — so consuming services don't reimplement
auth plumbing.

- **Async-first** (`httpx.AsyncClient`).
- **Typed package** (Pydantic v2 models plus a PEP 561 `py.typed` marker).
- **Scope:** the auth-consumer core (login, register, validate, refresh, logout,
  switch-project, API-key validation, profile). Not a full admin SDK.
- **Framework-agnostic:** no FastAPI dependency. Wire your own request handling.
- **Backend-safe cookie handling:** provider `Set-Cookie` credentials are never
  retained in the process-wide HTTP client.

## Install

```bash
pip install "magic-auth-client @ git+https://github.com/Andres77872/magic_auth_client.git@master"
# or, for local development:
pip install -e ".[dev]"
```

Requires Python ≥ 3.10. Depends only on `httpx` and `pydantic` v2.
Production consumers should pin a release tag or immutable commit SHA; keep sibling
editable installs only in development requirements.

## Quickstart

```python
import asyncio
from magic_auth_client import MagicAuthClient, MagicAuthConfig, AuthUnauthorizedError

async def main():
    async with MagicAuthClient(MagicAuthConfig.from_env()) as auth:
        login = await auth.login("alice", "pw", project_hash="ABC...")
        print(login.access_token, login.accessible_projects)

        # 2xx-with-valid:false is NOT an exception — inspect .valid
        result = await auth.validate(token=login.access_token)
        if not result.valid:
            print("token rejected:", result.message)

        try:
            await auth.refresh(login.refresh_token)   # form body, never Bearer
        except AuthUnauthorizedError as e:
            print(e.error_name, e.error_code)         # REFRESH_TOKEN_MISMATCH AUTH_1016

asyncio.run(main())
```

## Configuration

`MagicAuthConfig.from_env()` reads the same `AUTH_*` variables the existing
`api.magic_llm` consumer uses, so it's a drop-in:

| Env var | Purpose | Default |
|---|---|---|
| `AUTH_SERVICE_BASE_URL` | Base URL of the auth provider | `http://localhost:8005` |
| `AUTH_LOGIN_URL` … `AUTH_PROFILE_URL` | Per-endpoint URL overrides (optional) | derived from base URL |
| `PROJECT_HASH` | Default `project_hash` for `login()` (and delegation target) | `None` |
| `USER_GROUP_HASH` | Default `user_group_hash` for `register()` | `None` |
| `AUTH_FORWARD_USER_AGENT` | `User-Agent` sent on every request | `magic_auth_client/<version>` |
| `AUTH_FORWARD_TIMEOUT_SECONDS` | Request timeout (owned client only) | `10` |
| `AUTH_VERIFY_TLS` | Verify provider TLS certificates (owned client only) | `true` |
| `DELEGATED_AUTH_ENABLED` | Enable delegated auth (`validate_delegated_session`) | `false` |
| `DELEGATED_AUTH_TRUSTED_CLIENTS` | Trust map (see [Delegated auth](#delegated-auth)) | `{}` |

Per-endpoint override URLs (`AUTH_LOGIN_URL`, `AUTH_VALIDATE_URL`, …) take precedence
over `base_url`. `platform/login`, `switch-project`, and `check-availability` have no
override and always resolve from `base_url`.

## Connection pooling

Pass a dedicated `httpx.AsyncClient` to reuse a connection pool across auth requests.
The client **borrows** it and will not close it on `aclose()`. `api.auth` emits
browser-oriented access/refresh cookies, but a backend pool serves many users; the
library therefore replaces an empty borrowed cookie jar with `RejectingCookieJar`.
A borrowed client with preloaded cookies or default `Authorization`, `X-API-Key`, or
`Cookie` headers is rejected:

```python
import httpx
from magic_auth_client import MagicAuthClient, MagicAuthConfig, RejectingCookieJar

shared = httpx.AsyncClient(timeout=10.0, cookies=RejectingCookieJar())
auth = MagicAuthClient(MagicAuthConfig.from_env(), http_client=shared)
# ... reuse across many requests; close `shared` at app shutdown.
```

When no client is passed, `MagicAuthClient` creates and owns one (closed by `aclose()`
/ `async with`) with the same reject-all cookie behavior. Explicit per-call cookie
transports such as `validate(access_cookie=...)` and `refresh(..., use_cookie=True)`
still work; only response-cookie persistence is disabled.

## API

All methods are `async` and return a typed pydantic model.

| Method | Endpoint | Notes |
|---|---|---|
| `login(username, password, *, project_hash=None, remember_me=False)` | `POST /auth/login` | `project_hash` required (or config default) |
| `platform_login(username, password, *, remember_me=False)` | `POST /auth/platform/login` | root/admin, no project |
| `register(username, password, *, user_group_hash=None)` | `POST /auth/register` | `user_group_hash` required (or config default); enroll email with `add_email()` |
| `validate(*, token=None, access_cookie=None)` | `GET /auth/validate` | Bearer or `access_token` cookie; 200/`valid=False` not raised |
| `validate_api_key(api_key)` | `POST /auth/validate-api-key` | `X-API-Key` only; never sends `Authorization` |
| `logout(*, token=None, access_cookie=None)` | `POST /auth/logout` | |
| `refresh(refresh_token, *, use_cookie=False)` | `POST /auth/refresh` | form/cookie, never Bearer |
| `switch_project(access_token, project_hash, *, refresh_token=None)` | `POST /auth/switch-project` | Bearer header + form body |
| `check_availability(*, username=None, email=None)` | `POST /auth/check-availability` | |
| `get_profile(token)` | `GET /users/profile` | |
| `forgot_password(email_or_username, *, idempotency_key=None)` | `POST /auth/password/forgot` | Public request. Optional `Idempotency-Key`. A receipt does not confirm an account or delivery. |
| `reset_password(token, new_password)` | `POST /auth/password/reset` | no auth; weak password raises `WEAK_PASSWORD`; revokes all sessions, mints none |
| `change_password(token, current_password, new_password)` | `POST /auth/password/change` | Bearer; wrong current → `INVALID_CREDENTIALS`; preserves current session |
| `verify_email(token)` | `POST /auth/email/verify` | no auth; generic 202; revokes sessions on success |
| `list_emails(token)` | `GET /users/me/emails` | Bearer |
| `add_email(token, email, *, idempotency_key=None)` | `POST /users/me/emails` | Bearer; optional `Idempotency-Key`; enqueues an activation link |
| `resend_email_activation(token, email_id, *, idempotency_key=None)` | `POST /users/me/emails/{id}/resend` | Bearer; optional `Idempotency-Key`; cooldown-limited |
| `remove_email(token, email_id)` | `DELETE /users/me/emails/{id}` | Bearer; promotes next primary |
| `set_primary_email(token, email_id)` | `POST /users/me/emails/{id}/primary` | Bearer; address must be activated |
| `oauth_init(connection, *, return_origin, remember_me=False, purpose="login")` | `POST /auth/oauth/init` | project-scoped `X-API-Key`; returns an `OAuthInitResponse` carrying a single-use `init_token` |
| `oauth_start(init_token, redirect_uri, *, remember_me=None)` | `POST /auth/oauth/start` | returns the provider's authorization URL (the 303 `Location`; not followed); `remember_me` is sent only when not `None` |
| `oauth_callback(code, state, *, iss=None, error=None)` | `GET /auth/oauth/callback` | server-to-server; returns a `LoginResponse` |
| `list_oauth_providers()` | `GET /auth/oauth/providers` | project-scoped `X-API-Key`; enabled connections for the login page |
| `validate_delegated_session(*, delegation_api_key, access_token, …)` | `validate-api-key` + `validate` | see [Delegated auth](#delegated-auth) |

### Server-to-server, entitlement and system surfaces

These use a credential other than the end user's session (noted per row), send JSON
bodies, and return models that expose `http_status` — the provider answers some of
them with different 2xx codes that carry meaning (e.g. checkout: `202` created vs
`200` idempotent replay; Patreon confirm: `200` linked vs `202` neutral posture).
`http_status` is a private attribute: it never appears in `model_dump()`.

| Method | Endpoint | Notes |
|---|---|---|
| `get_billing_catalog(*, project_hash, bearer_token, provider="stripe", item_type=None)` | `GET /internal/projects/{hash}/billing/catalog` | billing S2S Bearer; consumer-safe catalog; `item_type` filters to `subscription_plan` / `credit_package` |
| `get_billing_status(user_hash, *, project_hash, bearer_token, provider="stripe")` | `GET /internal/users/{hash}/billing` | billing S2S Bearer; subscription facts + purchases; no history → `status="free"` |
| `get_billing_purchase(user_hash, purchase_ref, *, project_hash, bearer_token, provider="stripe")` | `GET /internal/users/{hash}/billing/purchases/{ref}` | billing S2S Bearer; unknown ref → `AuthNotFoundError` |
| `create_billing_checkout(user_hash, *, bearer_token, project_hash, intent_type, price_ref, success_url, cancel_url, …, idempotency_key=None)` | `POST /internal/users/{hash}/billing/checkout` | billing S2S Bearer; `intent_type` `subscription` / `credit_purchase`; `price_ref={"ref_type": "lookup_key", "value": …}`; key reuse with another body → `AuthConflictError` |
| `create_billing_portal(user_hash, *, bearer_token, project_hash, return_url, provider="stripe", idempotency_key=None)` | `POST /internal/users/{hash}/billing/portal` | billing S2S Bearer; hosted, restricted portal session |
| `request_billing_resync(user_hash, *, bearer_token, project_hash, reason=None)` | `POST /internal/users/{hash}/billing/resync` | billing S2S Bearer; always 202 — read `accepted` / `status` |
| `get_patreon_entitlement(user_hash, *, bearer_token)` | `GET /internal/users/{hash}/entitlements` | Patreon S2S Bearer; user-scoped (no project); no link → `status="free"` |
| `request_patreon_resync(user_hash, *, bearer_token, force=False, reason=None)` | `POST /internal/users/{hash}/entitlements/patreon/resync` | Patreon S2S Bearer; always 202 — read `accepted` / `status` |
| `request_patreon_link(token, *, patreon_email_hint=None, explicit_user_intent=False, confirm_email_match=False, public_base_url=None)` | `POST /auth/patreon/link/request` | user Bearer; generic accepted body, never returns proof material |
| `confirm_patreon_link(token, *, proof_token=None, lookup_id=None, secret=None, explicit_user_intent=False)` | `POST /auth/patreon/link/confirm` | user Bearer; `proof_token` is sent as the provider's `token` field; needs recent reauth |
| `get_patreon_link_status(token)` | `GET /auth/patreon/link/status` | user Bearer |
| `get_project_patreon_status(token)` | `GET /auth/validate` then `GET /auth/patreon/link/status` | verifies the configured project first |
| `unlink_patreon(token, *, explicit_user_intent=False, confirm_unlink=False)` | `DELETE /auth/patreon/link` | user Bearer; never revokes sessions; needs recent reauth |
| `resolve_email_identity(email, *, bearer_token)` | `POST /internal/email/resolve-identity` | **root** user's Bearer; is this an activated address of an account? |
| `send_template_email(recipient_email, template_code, *, bearer_token, variables=None, idempotency_key=None, notice_generation=None, provider_idempotency_key=None, priority=None)` | `POST /internal/email/send-template` | **root** user's Bearer; queues a known transactional template |
| `lookup_email_receipt(idempotency_key, *, bearer_token)` | `POST /internal/email/receipts/lookup` | Read an existing root-scoped receipt without enqueueing. Use `v1.<Unix seconds>.<32 lowercase random hex characters>` for a recoverable operation. |
| `get_credit_email_statuses(email_message_ids, *, bearer_token)` | `POST /internal/email/message-status/batch` | Read up to 200 distinct credit notices with the root Bearer. Match by ID and revision. Invalid items keep only a disputed ID and `invalid=true`. |
| `get_email_message_status(email_message_id, *, bearer_token)` | `POST /internal/email/message-status` | **root** user's Bearer; redacted delivery state; unknown id → `AuthNotFoundError` |
| `ping()` | `GET /system/ping` | no credential; raises like any call when the provider is down, so a health check can treat any exception as unhealthy |

Forgot, reset and verify return `PublicEmailAcceptance`. They require HTTP 202 and
an explicit Boolean `success=true`. The response cannot attest a password change,
activation or session loss. Check the current login separately and respect public
rate limits. An invalid acknowledgement must never trigger an automatic replay.

Patreon links belong to the user across projects. An application backend can
use its existing client configured with its own `project_hash`.

```python
status = await auth.get_project_patreon_status(access_token)
linked = status.is_linked
reported = status.entitlement.tier_code
eligible = status.eligible_tier({"silver", "gold"})
```

A session from another project raises `PermissionError` before the status call.
When the backend has already checked this session and project for this request,
`get_patreon_link_status` avoids a second validation. Its `is_linked` may be
`None` for an indeterminate response. Treat HTTP 503 as temporary unavailability.
A reported tier can be historical. Only `eligible_tier` checks status, freshness,
classification version and the application's accepted codes. Each application
decides what benefit to offer.

For linking, pass `explicit_user_intent=True`, a `patreon_email_hint` and optionally
`public_base_url` from trusted server configuration. The origin goes in
`X-Public-Base-Url` for that request only. The server checks its allowlist and
may enforce a fixed destination. A 202 is neutral. Let the same user confirm
the emailed code with a recent session. Never consume a proof on a GET or
send the token to analytics. Warn that unlinking affects all projects and
invalidates outstanding codes. None of these operations issues a session.

The internal email bodies carry no
`success`/`message` envelope, so those models do not extend `ActionResponse`.

A BFF that mirrors a provider reply to its own caller can reproduce it exactly with
`(resp.http_status, resp.model_dump(mode="json", exclude_unset=True))` — `exclude_unset`
keeps the explicit nulls the provider sent and invents no defaults — and on failure
with `(exc.status_code, exc.raw)`.

**Email login** needs no new method: `login()` already forwards the `username` field
verbatim, and the provider accepts an **activated email** there. Password login and
platform login send `remember_me`; credential responses expose the provider's resolved
value as `TokenPair.remember_me`.

Action-only password/email methods return the public `ActionResponse` model. For email
enqueue operations, reuse a stable `idempotency_key` when retrying the same logical
request. The client forwards it as `Idempotency-Key`. Credit notifications require
a recoverable key. A provider key alone cannot identify a credit notice. Before
creating or dispatching grants, verify the current root validation's
`session.email_grant_contract` equals `receipts-and-status-v1`.

Every method that reaches the provider on behalf of a user also accepts an optional `client_ip`. It is forwarded as
`X-Forwarded-For` so a trusted BFF can preserve end-user rate-limit attribution. Only
pass an address derived from the server-observed peer after applying the deployment's
trusted-proxy policy; never copy a browser-supplied forwarding header into this field.
They also accept a per-call `user_agent` override where request attribution is useful.

**OAuth sign-in** exposes only the *agnostic* legs. The project-specific concerns — the browser entry/return, the one-time delivery code, and the session cookie — belong to the consuming BFF, not this client. Neither start method follows the `303`; both return the provider's authorization URL for the BFF to hand to the browser as a top-level navigation. Both callback methods are server-to-server calls (no browser cookies) and return the same `LoginResponse` as password login, including the refresh token.

`oauth_init` / `oauth_start` / `oauth_callback` / `list_oauth_providers` are connection-parameterised and use the **inverted handshake**: the BFF authenticates to `/auth/oauth/init` with a project-scoped API key (`project_api_key` on the config, or `AUTH_PROJECT_API_KEY` via `from_env`; sent as `X-API-Key`, never logged, excluded from the config's `repr`). The provider derives the project from that credential and the provisioning group from the binding, so the body must not carry `project_hash` or `user_group_hash` — and the provider never calls back into the consumer. After `oauth_init`, `oauth_start` takes the `init_token`, the `redirect_uri` and optionally `remember_me`; everything that is *scope* — project, connection, return origin, provisioning group — was fixed at init time and cannot be influenced here. `remember_me` is the exception: it is a user preference, so the provider lets a start request override the value bound at init. It is sent only when it is not `None`, and only a real JSON boolean overrides — pass `None` (the default) to leave the init-time value alone, which is not the same as passing `False`.


Two callback error codes deserve their own message in a UI rather than a generic failure: `EXT_8031` (`OAUTH_USER_CANCELLED` — the user cancelled at the provider, HTTP 400) and `EXT_8032` (`OAUTH_ACCOUNT_LINK_REQUIRED` — an existing local account owns this e-mail, so the user must sign in and link, HTTP 409). Branch on `AuthApiError.error_name`, never on the provider's name.

## Delegated auth

Delegated (service-to-service) auth lets a trusted caller act on behalf of a *subject*
user from another project. There is **no special provider endpoint** — the client
composes two existing calls and applies a local trust policy:

1. `validate_api_key(delegation_api_key)` — validate the delegation key (`X-API-Key`).
2. `validate(token=access_token)` — validate the subject's Bearer session.
3. Run the trust-policy checks below; on success return a `DelegatedSession` whose
   identity is the **subject** user, with the delegator/key as metadata.

```python
result = await auth.validate_delegated_session(
    delegation_api_key="sk_pub1.secret",   # X-API-Key of the calling service
    access_token="subject-bearer-token",  # the subject user's session
    # target_project_hash / trusted_clients / enabled default to the config below
)
print(result.user_hash, result.source_project_hash, result.delegator_user_hash)
```

**Configuration.** Set on `MagicAuthConfig` (or via env in `from_env()`):

- `delegation_enabled` (`DELEGATED_AUTH_ENABLED`) — master switch.
- `project_hash` (`PROJECT_HASH`) — the **target** project the delegation key must belong to.
- `delegation_trusted_clients` (`DELEGATED_AUTH_TRUSTED_CLIENTS`) — a trust map
  `{source_project_hash: {key_public_id, …}}`. The env format is a CSV of
  `source:key` pairs, one per item (repeat the source for multiple keys), e.g.
  `"srcA:pub1,srcA:pub2,srcB:pub3"`. Parse it yourself with `parse_trusted_clients()`.

Any arg may be passed per-call to override config.

**Trust-policy checks** (mirroring `api.magic_llm`, evaluated in order). Failures raise
`DelegationError(reason, status_code)`:

| reason | status |
|---|---|
| `delegated_auth_disabled` | 403 |
| `delegated_missing_subject` | 401 |
| `delegated_trusted_clients_empty` | 403 |
| `delegation_key_invalid` | 401 |
| `delegation_key_wrong_project` | 403 |
| `delegation_key_not_registered` | 403 |
| `delegated_subject_invalid` | 401 |
| `delegated_source_project_not_allowed` | 403 |
| `delegation_key_not_trusted_for_source_project` | 403 |

Map `DelegationError.reason` / `.status_code` to your own HTTP response.

## Error handling

Transport failures raise `AuthTransportError`. Any non-2xx response raises an
`AuthApiError` subclass keyed on HTTP status:

```
MagicAuthError
├── AuthTransportError                # network/timeout/unparseable response
└── AuthApiError(status_code, error_code, error_name, category, message, details,
                 retry_after, retry_after_seconds, raw)
    ├── AuthBadRequestError      # 400 (incl. ambiguous_credentials)
    ├── AuthUnauthorizedError    # 401
    ├── AuthForbiddenError       # 403
    ├── AuthNotFoundError        # 404
    ├── AuthConflictError        # 409
    ├── AuthValidationError      # 422
    ├── AuthRateLimitError       # 429
    └── AuthServerError          # 5xx
```

The provider's `code` is a namespaced id (e.g. `AUTH_1001`); `error_name` is the
friendly alias (`INVALID_CREDENTIALS`). Branch on whichever you prefer:

```python
except AuthUnauthorizedError as e:
    if e.error_name == "REFRESH_TOKEN_MISMATCH":   # or e.error_code == "AUTH_1016"
        ...
```

Rate-limited responses preserve the raw `Retry-After` header in `.retry_after`.
`.retry_after_seconds` prefers the structured provider
`details.retry_after_seconds` value and otherwise parses a delta-seconds header; an
HTTP-date remains available only in `.retry_after`. Invalid JSON raises
`AuthTransportError`; a syntactically valid but malformed 2xx response preserves
Pydantic's `ValidationError` when the response does not satisfy its endpoint schema.

## Notes / non-goals

- **`valid=False` is not an error.** `validate` / `validate_api_key` can return HTTP
  200 with `valid=False`; inspect the field rather than catching an exception.
- **No JWT signature verification** — tokens are validated server-side.

### Not in the client (consumer responsibilities)

The client is intentionally **thin and stateless**. The following are left to each
consumer because they are stateful and deployment-specific (both `api.magic_llm` and
`magic-worlds-api` already implement their own):

- **Validation caching** — caching `validate` results would break revocation
  correctness; cache positives only, with a short TTL, in your app if needed.
- **Refresh coalescing / single-flight** — wrap `refresh()` to serialize concurrent
  refreshes of the same token and avoid "refresh reused" rejections.
- **Circuit breaker / retries** — wrap calls or inject a configured `httpx.AsyncClient`.
- **Transport** — e.g. WebSocket subprotocol token extraction; pass the extracted token
  string to `validate(token=...)`.

### Recommended consumer boundary

The shared client owns provider-stable behavior: endpoint resolution, form/JSON
encoding, credential placement, provider-cookie isolation, response parsing, and the
provider error vocabulary. Each consuming project should keep deployment/application
policy in its own adapter:

- browser refresh-cookie attributes and CSRF checks;
- expected-project enforcement and local user provisioning;
- validation caches, retries/circuit breakers, and refresh single-flight;
- mapping provider exceptions/models into that project's public HTTP contract.

This is the split used by `magic-worlds-api`, `api.findit.moe`, and `api.magic_llm`;
their existing reject-all cookie-jar implementations can be replaced by the exported
`RejectingCookieJar` or omitted when they pass an otherwise empty dedicated client.

## Testing

```bash
pip install -e ".[dev]"
pytest -p no:cacheprovider
```

Tests use `httpx.MockTransport` and an ephemeral loopback HTTP listener. They run offline.

## MCP resource servers

Pass a backend-only `MCPResource(issuer=..., resource_id=..., secret=...)` to
`await client.introspect_mcp_token(token, resource=service)`. The client sends
the opaque token to the configured service at `/oauth/introspect`
with the service's Basic credentials. It returns `None` for an inactive token,
an `MCPIdentity` for an active token, and raises `AuthTransportError` for a
failed service exchange. Deny access on failure. Check issuer, exact audience,
expiry, scope, application, project and local authorization on every request.
Only explicitly registered administrative resources receive a current
`user_type`. Do not infer a role from a successful exchange.

For a sensitive web approval, use `validate(token=..., include_recent_auth=True)`
with the platform session. Require `valid`, the correct project and actor, and
`(response.session or {}).get("recent_auth") is True`. A refreshed access token
alone does not prove a recent sign-in. Older issuers omit that optional proof.

### Projected client permissions

Use `client.verify_mcp_token(token, resource=service, policy=policy)` for
binding-aware resources. The policy checks expiry, exact issuer, audience,
project, scopes, subject, role and a known versioned profile. The resource
continues to check tool visibility and permission on the target object. Only
the issuer supplies `identity.binding` (id, revision, profile, optional
immutable legacy restriction key and shared-history indicator). Shared
restrictions never establish operation ownership. An absent or unknown
profile denies access.
Both introspection and binding discovery preserve the exact OAuth `client_id`
(up to 255 printable ASCII characters without spaces). This includes long
Client ID Metadata Document URLs such as Gemini's. Upgrade consumers before
enabling these clients. Earlier versions reject a binding list containing even
one ID longer than 100 characters.

`list_mcp_bindings(resource=service)` retrieves only this audience's active
profiles for signed-in reviews. Never use a migration reference in place of
the OAuth client ID.

```python
from magic_auth_client import MCPPolicy, ResourceMetadata

metadata = ResourceMetadata(
    issuer=service.issuer, audience="https://reports.example/mcp", name="Reports",
)
policy = MCPPolicy(metadata, project="project-id", profiles=frozenset({"reader.v1"}))
identity = await client.verify_mcp_token(token, resource=service, policy=policy)
```

`AccessDenied` distinguishes invalid authorization from insufficient permissions.
`MCPServiceError` is an `AuthTransportError` with a safe reason. Return 503 for
a service credential or issuer failure without prompting for user login.

### Share the local provider connection

For a product on the same protected network as its auth provider, use the
existing backend HTTP service origin as `base_url` and set `local_mcp_issuer`
to the exact registered public HTTPS issuer. Both are existing product
settings. An application with a shared `httpx.AsyncClient` should pass that
same client with `trust_env=False`. The application owns its lifetime.

```python
from magic_auth_client import MagicAuthClient, MagicAuthConfig

config = MagicAuthConfig(base_url=auth_service_url, local_mcp_issuer=service.issuer)
async with MagicAuthClient(config, http_client=auth_pool) as client:
    identity = await client.verify_mcp_token(token, resource=service, policy=policy)
```

The SDK sends `/oauth/introspect` and `/oauth/resource-bindings` to the same
local service and pool as session validation. It sets the HTTP Host header
from the registered issuer for those two calls only. Session headers, cookies
and service credentials stay separate. The issuer and audience used to
validate tokens and the public discovery, login and renewal endpoints do
not change. Connections are reused, authorization decisions are checked per
request, and a failure does not trigger a redirect or public retry.

Use a service origin without a path, query or user credentials. Local mode
accepts loopback, RFC 1918, unique local IPv6, `localhost` and
`host.docker.internal`. Plain HTTP transmits the bearer token and service
credentials without encryption. The deployment must protect this internal
link. A private IP alone provides no transport protection. See
[RFC 7662 sections 2 and 4](https://www.rfc-editor.org/rfc/rfc7662#section-2).
Clients without `local_mcp_issuer` keep the original verified HTTPS issuer
transport.

### Optional ASGI integration

Install the `mcp` extra only on resource servers. From
`magic_auth_client.mcp_server`, construct one `ToolServer` per route and
return `await serve(server, request, actor)` from the existing application's
POST handler. Handlers receive `(actor, context)` for listing and
`(params, actor, context)` for invocation. Both must enforce local policy.
Pass `context=ToolContext(dependencies=..., revalidate=...)` with only the
dependencies a handler needs. Keep raw HTTP credentials at the boundary.
A synchronous `observer` can receive one `TransportEvent` per dispatch.
Only set `context.operation` to a trusted, validated tool name. Telemetry
never replaces the product's transactional receipt or authorization checks.
An application can use an in-process verifier or its own optional execution
identity. Only an explicitly public server should set `protected=False`.

Use `ResourceBoundary` or `check_origin` before reading a bearer with
`credential(request)`. Handle `AccessDenied` with `denial(metadata, exc)`.
Expose `metadata.document()` at `metadata.metadata_path`. The adapter
delegates negotiation, dispatch and result types to the official stateless
MCP server. It also enforces bounded, unambiguous JSON, correlated headers
and notification safety. It has no listener or shared request state.

`ResourceBoundary` removes query strings from Uvicorn access records for
its resource, metadata and browser review paths. Use `redact_paths` for
other route prefixes in the same app that need the same log policy without
changing their CORS behavior. A standalone OAuth issuer can install
`magic_auth_client.mcp.ProtocolAccessLogFilter(frozenset(paths)).install()`
without importing the ASGI extra. Configure upstream access logs separately.

For local cursors use `magic_auth_client.signing.Signer` with an independent
key and a fixed namespace. Bind the subject, operation, version and filters
to the cursor. The SDK never reads environment files or stores credentials.
Run `pytest -p no:cacheprovider` with `.[dev,mcp]` for the ASGI tests.
