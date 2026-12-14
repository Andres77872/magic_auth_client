"""Install magic-auth-client[mcp] to serve MCP in an existing ASGI application."""

from .http import NO_STORE, ResourceBoundary, check_origin, credential, denial
from .transport import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    RpcError,
    ToolContext,
    ToolServer,
    TransportEvent,
    rpc_error,
    serve,
    tool_result,
)

__all__ = [
    "INVALID_PARAMS",
    "INVALID_REQUEST",
    "NO_STORE",
    "ResourceBoundary",
    "RpcError",
    "ToolContext",
    "ToolServer",
    "TransportEvent",
    "check_origin",
    "credential",
    "denial",
    "rpc_error",
    "serve",
    "tool_result",
]
