"""Deterministic, purpose-bound fingerprints. Products choose their own signed fields."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


@dataclass(frozen=True)
class Signer:
    key: bytes = field(repr=False)
    namespace: tuple[str, ...]

    def __post_init__(self):
        if len(self.key) < 32 or not self.namespace or not all(self.namespace):
            raise ValueError("A signing key and namespace are required")

    def digest(self, purpose: str, *parts) -> str:
        """v1 canonical form. Change the namespace when changing the meaning of fields."""
        if not purpose:
            raise ValueError("A signing purpose is required")
        data = canonical_json([purpose, *self.namespace, *parts])
        return hmac.new(self.key, data, hashlib.sha256).hexdigest()

    def cursor(self, context, value: str) -> str:
        if not value:
            raise ValueError("Empty continuation")
        return "v1." + self.digest("cursor.v1", context, value) + "." + value

    def open_cursor(self, context, cursor: str) -> str:
        if isinstance(cursor, str):
            version, _, rest = cursor.partition(".")
            signature, _, value = rest.partition(".")
            if (
                version == "v1"
                and value
                and signature.isascii()
                and hmac.compare_digest(signature, self.digest("cursor.v1", context, value))
            ):
                return value
        raise ValueError("Invalid continuation")
