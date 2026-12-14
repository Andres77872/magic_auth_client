"""Header-only authentication, origin checks and route-local CORS for ASGI apps."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import get_route_path

from ..mcp import AccessDenied, ProtocolAccessLogFilter, ResourceMetadata, https_origin

NO_STORE = {"Cache-Control": "no-store"}
PROTOCOL_HEADERS = ("mcp-method", "mcp-name", "mcp-protocol-version")


def check_origin(headers: Headers, metadata: ResourceMetadata, origins: Iterable[str] = ()):
    hosts = headers.getlist("host")
    supplied = headers.getlist("origin")
    if (
        len(hosts) != 1
        or hosts[0].lower() != urlsplit(metadata.audience).netloc.lower()
        or len(supplied) > 1
        or (supplied and supplied[0] not in (metadata.origin, *origins))
    ):
        raise AccessDenied(403, "forbidden")


def credential(request: Request, *, session: bool = False) -> str:
    """Reject alternate, ambiguous and query-string credentials before introspection."""
    headers = request.headers
    if (
        request.scope.get("query_string")
        or any(
            key in headers for key in ("x-api-key", "x-delegation-api-key", "x-access-token", "token")
        )
        or any(len(headers.getlist(key)) > 1 for key in PROTOCOL_HEADERS)
    ):
        raise AccessDenied(400, "invalid_request")
    values = headers.getlist("authorization")
    if not values:
        raise AccessDenied(401, "authorization_required")
    if len(values) != 1:
        raise AccessDenied(400, "invalid_request")
    match = re.fullmatch(r"Bearer ([a-zA-Z0-9_~.+/-]+=*)", values[0], re.I | re.ASCII)
    if not match or len(match[1]) > (16384 if session else 512):
        raise AccessDenied(401, "invalid_token")
    return match[1]


def denial(metadata: ResourceMetadata, exc: AccessDenied, *, headers=None) -> JSONResponse:
    result = {**NO_STORE, **(headers or {})}
    if exc.status == 401 or exc.reason == "insufficient_scope":
        result["WWW-Authenticate"] = metadata.challenge(exc.reason)
    if exc.status == 429:
        result["Retry-After"] = "60"
    return JSONResponse({"error": exc.reason}, exc.status, headers=result)


class ResourceBoundary(CORSMiddleware):
    """Replace the application's CORS only for configured resource and review paths.

    The resolver returns (metadata, extra_origins) or None when disabled.
    Credentialed browser review routes are deliberately separate from the MCP.
    """

    def __init__(
        self, app, *, resource_path: str, resolve: Callable, review_paths=(), redact_paths=(), **cors_options
    ):
        super().__init__(app, **cors_options)
        self.paths = (resource_path, "/.well-known/oauth-protected-resource" + resource_path)
        self.resolve = resolve
        self.review_paths = tuple(review_paths)
        ProtocolAccessLogFilter(
            frozenset(self.paths), frozenset((*self.review_paths, *redact_paths))
        ).install()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await super().__call__(scope, receive, send)
        path = get_route_path(scope)
        review = any(path == p or path.startswith(p + "/") for p in self.review_paths)
        if not review and path.rstrip("/") not in self.paths:
            return await super().__call__(scope, receive, send)
        config = self.resolve(scope)
        if not config or path.endswith("/"):
            return await Response(status_code=404, headers=NO_STORE)(scope, receive, send)
        metadata, origins = config
        if metadata.path != self.paths[0]:
            raise ValueError("Incorrect resource mount")
        allowed = {metadata.origin, *map(https_origin, origins)}
        try:
            check_origin(Headers(scope=scope), metadata, allowed)
        except AccessDenied as exc:
            return await denial(metadata, exc)(scope, receive, send)
        cors = CORSMiddleware(
            self.app,
            allow_origins=list(allowed),
            allow_methods=["GET", "POST"],
            allow_credentials=review,
            allow_headers=["Authorization", "Content-Type", "Accept", *PROTOCOL_HEADERS],
            expose_headers=["WWW-Authenticate", "Retry-After", "X-Request-ID"],
        )
        started = False

        async def no_store(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        try:
            await cors(scope, receive, no_store)
        except Exception:
            if started:
                raise
            await JSONResponse({"error": "temporarily_unavailable"}, 503, headers=NO_STORE)(
                scope, receive, send
            )
