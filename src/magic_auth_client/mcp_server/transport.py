"""One stateless Streamable HTTP adapter around the official MCP Python server."""

from __future__ import annotations

import base64
import json
import logging
import math
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from mcp.server.caching import CacheHint
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp.types import CallToolResult, ListToolsResult
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .http import NO_STORE, PROTOCOL_HEADERS

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602
HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022
VERSION = "io.modelcontextprotocol/protocolVersion"
SUPPORTED = [*MODERN_PROTOCOL_VERSIONS, *reversed(HANDSHAKE_PROTOCOL_VERSIONS)]
NAMED = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}


class RpcError(Exception):
    """Only use with a public, non-sensitive message and optional safe data."""

    def __init__(self, code: int, message: str, *, status_code: int = 200, data: Any = None):
        super().__init__(message)
        self.code, self.status_code, self.data = code, status_code, data


def rpc_error(request_id: Any, error: RpcError, *, with_id: bool = True) -> JSONResponse:
    detail = {"code": error.code, "message": str(error)}
    if error.data is not None:
        detail["data"] = error.data
    body = {"jsonrpc": "2.0", "error": detail}
    if with_id:
        body["id"] = request_id
    return JSONResponse(body, error.status_code, headers=NO_STORE)


def tool_result(data: dict, *, failed: bool = False) -> dict:
    return {
        "structuredContent": data,
        "isError": failed,
        "content": [
            {
                "type": "text",
                "text": json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")),
            }
        ],
    }


@dataclass
class ToolContext:
    """Request-scoped dependencies supplied by the application. No HTTP credentials."""

    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    dependencies: Any = field(default=None, repr=False)
    revalidate: Callable[[], Awaitable[Any]] | None = field(default=None, repr=False)
    operation: str = "transport"
    denial: str | None = None
    rpc_error: bool = False
    tool_error: bool = False


@dataclass(frozen=True)
class TransportEvent:
    """Operational telemetry only. Transactional audit remains with the application."""

    request_id: str
    server: str
    operation: str
    outcome: str
    status: int
    elapsed_ms: float


@dataclass
class _Exchange:
    context: ToolContext
    actor: Any
    params: dict
    error: Exception | None = None
    validated_result: bool = False


@dataclass(frozen=True)
class ToolServer:
    """Handlers own tool visibility and authorization on every invocation.

    List receives (actor, context). Call receives (params, actor, context).
    No actor, token, schema, tool result or exception is stored on the server.
    """

    info: dict[str, str]
    instructions: str
    list_tools: Callable[[Any, ToolContext], Awaitable[list]]
    call_tool: Callable[[dict, Any, ToolContext], Awaitable[dict | CallToolResult]]
    max_bytes: int
    protected: bool = True
    observer: Callable[[TransportEvent], None] | None = field(default=None, repr=False)
    _server: Server = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        if self.max_bytes <= 0:
            raise ValueError("Invalid request limit")
        server = Server(
            **self.info,
            instructions=self.instructions,
            cache_hints={"server/discover": CacheHint(scope="private" if self.protected else "public")},
            on_list_tools=self._list,
            on_call_tool=self._call,
        )
        object.__setattr__(self, "_server", server)

    async def _list(self, ctx, params):
        exchange = ctx.request.scope["mcp.exchange"]
        try:
            items = await self.list_tools(exchange.actor, exchange.context)
            private = self.protected or exchange.actor is not None
            result = ListToolsResult(
                tools=items, ttl_ms=0, cache_scope="private" if private else "public"
            )
            exchange.validated_result = True
            return result
        except Exception as exc:
            # Never let the protocol engine log or reflect domain exceptions.
            exchange.error = exc
        raise MCPError(-32603, "Request failed")

    async def _call(self, ctx, params):
        exchange = ctx.request.scope["mcp.exchange"]
        try:
            result = await self.call_tool(exchange.params, exchange.actor, exchange.context)
            validated = CallToolResult.model_validate(result)
            exchange.context.tool_error = validated.is_error
            exchange.validated_result = True
            return validated
        except Exception as exc:
            exchange.error = exc
        raise MCPError(-32603, "Request failed")

    async def dispatch(self, scope, receive, send):
        # A stateless request is the unit of concurrency and cancellation. Its
        # task group is closed before returning, even on a client disconnect.
        # Trusted host/origin checks run at the resource boundary before auth.
        manager = StreamableHTTPSessionManager(
            self._server,
            stateless=True,
            json_response=True,
            max_request_body_size=self.max_bytes,
            security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
        async with manager.run():
            await manager.handle_request(scope, receive, send)


def _unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def _number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError
    return number


async def _message(request: Request, limit: int):
    headers = request.headers
    if any(len(headers.getlist(h)) > 1 for h in (*PROTOCOL_HEADERS, "content-type")):
        raise RpcError(INVALID_REQUEST, "Duplicate headers", status_code=400)
    if headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        raise RpcError(INVALID_REQUEST, "Expected application/json", status_code=415)
    accepts = {
        v.partition(";")[0].strip().lower() for h in headers.getlist("accept") for v in h.split(",")
    }
    if accepts and not accepts.intersection(("application/json", "application/*", "*/*")):
        raise RpcError(INVALID_REQUEST, "Response requires application/json", status_code=406)
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > limit:
            raise RpcError(PARSE_ERROR, "Content limit exceeded", status_code=413)
        data.extend(chunk)
    try:
        body = json.loads(
            data.decode(), object_pairs_hook=_unique, parse_constant=_number, parse_float=_number
        )
        # Exclude lone surrogates before handing any user text to a handler.
        json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
    except (ValueError, RecursionError):
        raise RpcError(PARSE_ERROR, "Parse error", status_code=400) from None
    if (
        not isinstance(body, dict)
        or body.get("jsonrpc") != "2.0"
        or not isinstance(body.get("method"), str)
        or not body["method"]
        or set(body) - {"jsonrpc", "method", "params", "id"}
        or ("id" in body and (type(body["id"]) not in (str, int) or len(str(body["id"])) > 128))
    ):
        raise RpcError(INVALID_REQUEST, "Invalid Request", status_code=400)
    return body


def _validate(headers, method, params):
    if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
        raise RpcError(INVALID_PARAMS, "Expected object parameters", status_code=400)
    meta = params.get("_meta", {})
    version = headers.get("mcp-protocol-version")
    if version is not None and version not in SUPPORTED:
        raise RpcError(
            UNSUPPORTED_VERSION,
            "Unsupported protocol version",
            status_code=400,
            data={"requested": version[:64], "supported": SUPPORTED},
        )
    modern = VERSION in meta or version in MODERN_PROTOCOL_VERSIONS or method == "server/discover"
    name = headers.get("mcp-name")
    if name is not None and name.startswith("=?base64?") and name.endswith("?="):
        try:
            name = base64.b64decode(name[9:-2], validate=True).decode()
        except ValueError:
            raise RpcError(HEADER_MISMATCH, "Invalid Mcp-Name", status_code=400) from None
    if (
        (modern and (not version or meta.get(VERSION) != version))
        or ((modern or "mcp-method" in headers) and headers.get("mcp-method") != method)
        or (name is not None and (method not in NAMED or name != params.get(NAMED[method])))
        or (modern and method in NAMED and name is None)
    ):
        raise RpcError(HEADER_MISMATCH, "Header mismatch", status_code=400)
    if modern and version not in MODERN_PROTOCOL_VERSIONS:
        raise RpcError(
            UNSUPPORTED_VERSION,
            "Unsupported protocol version",
            status_code=400,
            data={"requested": version, "supported": SUPPORTED},
        )
    if method == "tools/list" and params.get("cursor") is not None:
        raise RpcError(INVALID_PARAMS, "Invalid cursor", status_code=400)
    if method == "tools/call" and (
        not isinstance(params.get("name"), str)
        or not isinstance(params.get("arguments", {}), dict)
        or set(params) - {"name", "arguments", "_meta"}
    ):
        raise RpcError(INVALID_PARAMS, "Expected a tool name and arguments object")
    if modern and not isinstance(meta.get("io.modelcontextprotocol/clientCapabilities"), dict):
        raise RpcError(INVALID_PARAMS, "Client capabilities required", status_code=400)
    if not modern and method == "initialize" and isinstance(params.get("protocolVersion"), str):
        # Original handshake clients could send just their protocolVersion.
        # Client info is purely informational, never used to authorize.
        params.setdefault("clientInfo", {"name": "unknown", "version": "0"})
        params.setdefault("capabilities", {})


async def _post(server, request, exchange, message):
    payload = json.dumps(message, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    # Adapt the JSON-only response negotiation to the official server, which
    # otherwise requires explicit SSE even on stateless JSON requests.
    headers = [(k, v) for k, v in request.scope["headers"] if k.startswith(b"mcp-")]
    headers.extend(
        [
            (b"content-type", b"application/json"),
            (b"accept", b"application/json, text/event-stream"),
            (b"content-length", str(len(payload)).encode()),
        ]
    )
    scope = {**request.scope, "headers": headers, "mcp.exchange": exchange}
    sent = False
    response = bytearray()
    status = 500

    async def receive():
        nonlocal sent
        if sent:
            return await request.receive()
        sent = True
        return {"type": "http.request", "body": payload, "more_body": False}

    async def send(event):
        nonlocal status
        if event["type"] == "http.response.start":
            status = event["status"]
        elif event["type"] == "http.response.body":
            response.extend(event.get("body", b""))

    await server.dispatch(scope, receive, send)
    if exchange.error is not None:
        raise exchange.error
    if exchange.validated_result and status == 200:
        # The official server already serialized the validated result. Do not
        # parse and serialize a complete catalog or a large tool result twice.
        return Response(bytes(response), status, headers=NO_STORE, media_type="application/json")
    data = json.loads(response)
    # listChanged is false for stateless tools. Omit the optional false
    # field for peers that compare the original capabilities object exactly.
    capabilities = data.get("result", {}).get("capabilities", {})
    if capabilities.get("experimental") == {}:
        del capabilities["experimental"]
    tools = capabilities.get("tools")
    if tools == {"listChanged": False}:
        tools.clear()
    if "error" in data:
        exchange.context.rpc_error = True
        if server.protected:
            # An engine diagnostic may echo metadata or schema input.
            detail = data["error"]
            detail["message"] = "Invalid request" if status < 500 else "Request failed"
            detail.pop("data", None)
    return JSONResponse(data, status, headers=NO_STORE)


async def _handle(server, request, actor, context):
    request_id = None
    try:
        message = await _message(request, server.max_bytes)
        request_id = message.get("id")
        method = message["method"]
        params = message.get("params", {})
        if method in ("initialize", "server/discover", "ping", "tools/list", "tools/call"):
            context.operation = method
        _validate(request.headers, method, params)
        if request_id is None:
            return Response(status_code=202, headers=NO_STORE)
        return await _post(server, request, _Exchange(context, actor, params), message)
    except RpcError as exc:
        context.rpc_error = True
        return rpc_error(request_id, exc)


async def serve(
    server: ToolServer, request: Request, actor, *, context: ToolContext | None = None
) -> Response:
    """Dispatch after authentication and expose only explicit dependencies to handlers."""
    call = context or ToolContext()
    start = time.monotonic()
    status, outcome = 500, "failed"
    try:
        response = await _handle(server, request, actor, call)
        status = response.status_code
        if call.rpc_error or status >= 400:
            outcome = "rejected"
        elif call.tool_error:
            outcome = "tool_error"
        else:
            outcome = "accepted" if status == 202 else "success"
        response.headers["X-Request-ID"] = call.request_id
        return response
    finally:
        if server.observer is not None:
            event = TransportEvent(
                call.request_id,
                server.info["name"],
                call.operation,
                outcome,
                status,
                (time.monotonic() - start) * 1000,
            )
            try:
                server.observer(event)
            except Exception:
                # Never replay an effect or expose an observer's exception.
                logging.getLogger(__name__).warning("MCP transport observer unavailable")
