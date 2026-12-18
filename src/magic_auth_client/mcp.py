"""Resource-server contracts. Importing these types does not load an ASGI server."""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from .exceptions import AuthTransportError


@dataclass(frozen=True)
class ProtocolAccessLogFilter:
    """Omit query strings from Uvicorn logs on designated protocol paths only.

    Configure this before handling a request. An invalid credential or an
    unrecognized parameter must not appear in a rejection or redirect log.
    """

    paths: frozenset[str]
    subtrees: frozenset[str] = frozenset()

    def install(self) -> None:
        # Filters compare by value, so repeated app construction is idempotent.
        logging.getLogger("uvicorn.access").addFilter(self)

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) == 5 and isinstance(args[2], str):
            path, query, _ = args[2].partition("?")
            if query and (
                path.rstrip("/") in self.paths
                or any(path == root or path.startswith(root + "/") for root in self.subtrees)
            ):
                record.args = (*args[:2], path, *args[3:])
        return True


def https_origin(value: str) -> str:
    parts = urlsplit(value)
    if (
        not parts.hostname
        or parts.username is not None
        or parts.port == 0
        or value != "https://" + parts.netloc
        or parts.netloc.endswith(":")
        or not re.fullmatch(r"https://[a-zA-Z0-9.\-:\[\]]+", value)
    ):
        raise ValueError("Expected an HTTPS origin")
    return value


class MCPResource(BaseModel):
    """Server credentials for one audience. Never give these to an OAuth client."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)
    issuer: str
    resource_id: str = Field(min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9_.-]+$")
    secret: SecretStr = Field(repr=False, exclude=True, min_length=1)
    _issuer = field_validator("issuer")(https_origin)


class MCPBinding(BaseModel):
    """An enabled association projected by the issuer only to its owning resource."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)
    id: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    revision: int = Field(ge=1)
    profile: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$")
    # An immutable migration reference to a previous restriction, never an OAuth alias.
    legacy_key: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    legacy_shared: bool = False

    @model_validator(mode="after")
    def shared_origin(self):
        if self.legacy_shared and not self.legacy_key:
            raise ValueError("Shared history requires a restriction reference")
        return self


# A published OAuth client ID can be a per-connection HTTPS URL (e.g. Gemini).
# Keep it intact in both projections, independently of the shorter binding ID.
MCPClientId = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[!-~]+$")]


class MCPClientBinding(MCPBinding):
    client_id: MCPClientId


class MCPIdentity(BaseModel):
    """Active grant. Older issuers may omit the binding, and ordinary resources omit roles."""

    model_config = ConfigDict(frozen=True, strict=True, hide_input_in_errors=True)
    active: Literal[True]
    iss: str = Field(min_length=1)
    aud: str = Field(min_length=1)
    sub: str = Field(min_length=1)
    client_id: MCPClientId
    project_hash: str = Field(min_length=1)
    scope: str
    exp: int
    user_type: str | None = None
    binding: MCPBinding | None = None

    @field_validator("active", mode="before")
    @classmethod
    def active_boolean(cls, value):
        if value is not True:
            raise ValueError("Expected an active grant")
        return value


class MCPServiceError(AuthTransportError):
    """A resource credential, capacity or issuer problem. Do not prompt the user for login."""

    def __init__(self, reason: str = "temporarily_unavailable"):
        super().__init__(reason)
        self.reason = reason


class AccessDenied(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


@dataclass(frozen=True)
class ResourceMetadata:
    issuer: str
    audience: str
    scopes: tuple[str, ...] = ("mcp.access",)
    name: str = ""
    advertised_scopes: tuple[str, ...] = ()

    def __post_init__(self):
        https_origin(self.issuer)
        https_origin(self.origin)
        if (
            not self.path.startswith("/")
            or self.audience != self.origin + self.path
            or (
                not re.fullmatch(r"/[a-zA-Z0-9/_.~-]+", self.path)
                or any(item in ("", ".", "..") for item in self.path[1:].split("/"))
            )
        ):
            raise ValueError("Expected a canonical resource URL")
        if not self.scopes or not all(
            re.fullmatch(r"[A-Za-z0-9_.:-]+", s) for s in self.scopes + self.advertised_scopes
        ):
            raise ValueError("Invalid resource scopes")

    @property
    def origin(self) -> str:
        return "https://" + urlsplit(self.audience).netloc

    @property
    def path(self) -> str:
        return urlsplit(self.audience).path

    @property
    def metadata_path(self) -> str:
        return "/.well-known/oauth-protected-resource" + self.path

    def document(self) -> dict:
        return {
            "resource": self.audience,
            **({"resource_name": self.name} if self.name else {}),
            "authorization_servers": [self.issuer],
            "scopes_supported": list(self.scopes + self.advertised_scopes),
            "bearer_methods_supported": ["header"],
        }

    def challenge(self, reason: str | None = None) -> str:
        value = f'Bearer resource_metadata="{self.origin}{self.metadata_path}", scope="{" ".join(self.scopes)}"'
        if reason in ("invalid_token", "insufficient_scope"):
            value += f', error="{reason}"'
        return value


@dataclass(frozen=True)
class MCPPolicy:
    """Verify current claims after remote introspection or an in-process lookup.

    Roles and profiles are opaque to this library. A missing profile is never
    inferred from the client name, redirect URI or a previous authorization.
    """

    metadata: ResourceMetadata
    project: str
    profiles: frozenset[str]
    roles: frozenset[str] = frozenset()
    valid_subject: Callable[[str], bool] = bool
    clock: Callable[[], float] = time.time

    def __post_init__(self):
        if not self.project.strip() or not self.profiles or not all(self.profiles):
            raise ValueError("Project and allowed binding profiles are required")

    def verify(self, identity: MCPIdentity | None) -> MCPIdentity:
        if (
            identity is None
            or identity.active is not True
            or identity.iss != self.metadata.issuer
            or identity.aud != self.metadata.audience
            or identity.exp <= self.clock()
            or not self.valid_subject(identity.sub)
        ):
            raise AccessDenied(401, "invalid_token")
        if not set(self.metadata.scopes).issubset(identity.scope.split()):
            raise AccessDenied(403, "insufficient_scope")
        if (
            identity.project_hash != self.project
            or (self.roles and identity.user_type not in self.roles)
            or identity.binding is None
            or identity.binding.profile not in self.profiles
        ):
            raise AccessDenied(403, "access_denied")
        return identity
