"""Audience-specific OAuth introspection for an external MCP resource server."""
from __future__ import annotations

from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator


class MCPResource(BaseModel):
    """Backend credentials for a registered service, separate from OAuth app credentials."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)
    issuer: str
    resource_id: str = Field(min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9_.-]+$")
    secret: SecretStr = Field(repr=False, exclude=True, min_length=1)

    @field_validator("issuer")
    @classmethod
    def https_origin(cls, value: str) -> str:
        parts = urlsplit(value)
        if (
            not parts.hostname or parts.username is not None or parts.port == 0
            or value != "https://" + parts.netloc or parts.netloc.endswith(":")
            or any(c.isspace() or c in "\\?#" for c in value)
        ):
            raise ValueError("The MCP issuer must be an HTTPS origin")
        return value


class MCPIdentity(BaseModel):
    """An active response. Only a resource opted into admin access receives user_type."""

    model_config = ConfigDict(frozen=True, strict=True, hide_input_in_errors=True)
    active: Literal[True]
    iss: str = Field(min_length=1)
    aud: str = Field(min_length=1)
    sub: str = Field(min_length=1)
    client_id: str = Field(min_length=1)
    project_hash: str = Field(min_length=1)
    scope: str
    exp: int
    user_type: str | None = None
