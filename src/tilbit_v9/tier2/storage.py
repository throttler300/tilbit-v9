"""Tier 2 Local R2/S3 + S3 Object Lock WORM Object Store Adapter.

Enforces immutable create-only (If-None-Match: *) writes and strict WORM delete denial
on all worm/ prefixes, simulating S3 Object Lock COMPLIANCE + LEGAL_HOLD ON.
"""

from __future__ import annotations

import json
from typing import Any


class ObjectAlreadyExistsError(FileExistsError):
    """Raised on If-None-Match: * violation."""


class ObjectNotFoundError(FileNotFoundError):
    """Raised when reading a missing object."""


class WormImmutabilityError(PermissionError):
    """Raised on any attempt to delete or overwrite a WORM-protected object."""


class LocalWormObjectStore:
    """In-memory R2/S3 + WORM store with strict prefix isolation."""

    def __init__(self) -> None:
        self._objects: dict[str, bytes] = {}

    def put_immutable(self, key: str, data: bytes) -> None:
        if key in self._objects:
            raise ObjectAlreadyExistsError(f"Immutable object already exists: {key}")
        self._objects[key] = bytes(data)

    def put_json_immutable(self, key: str, obj: Any) -> bytes:
        raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.put_immutable(key, raw)
        return raw

    def put_mutable(self, key: str, data: bytes) -> None:
        if key.startswith("worm/"):
            raise WormImmutabilityError(f"Cannot mutably overwrite WORM key: {key}")
        self._objects[key] = bytes(data)

    def get(self, key: str) -> bytes:
        if key not in self._objects:
            raise ObjectNotFoundError(f"Object not found: {key}")
        return self._objects[key]

    def get_json(self, key: str) -> Any:
        return json.loads(self.get(key).decode("utf-8"))

    def exists(self, key: str) -> bool:
        return key in self._objects

    def delete(self, key: str) -> bool:
        if key.startswith("worm/"):
            raise WormImmutabilityError(f"WORM COMPLIANCE/LEGAL_HOLD denies delete on: {key}")
        return self._objects.pop(key, None) is not None

    def list_prefix(self, prefix: str) -> list[str]:
        return sorted(k for k in self._objects if k.startswith(prefix))
