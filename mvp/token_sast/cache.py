"""Persistent shared function-summary cache."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from copy import deepcopy
from pathlib import Path
from typing import Any


class FunctionSummaryCache:
    """Cache summaries by function identity, tracked value, and security property."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._entries: dict[str, dict[str, Any]] = {}
        self.hits = 0
        self.misses = 0
        self.writes = 0
        if path.exists():
            payload = json.loads(path.read_text(encoding="utf-8"))
            if payload.get("schema_version") == "2.0.0":
                self._entries = dict(payload.get("entries", {}))

    @staticmethod
    def make_key(
        *,
        repository_id: str,
        path: str,
        function: str,
        body_hash: str,
        tracked_value: str | None,
        property_name: str,
    ) -> tuple[str, dict[str, str]]:
        key_data = {
            "summary_policy_version": "6",
            "repository_id": repository_id,
            "path": path,
            "function": function,
            "body_hash": body_hash,
            "tracked_value": tracked_value or "*",
            "property": property_name,
        }
        encoded = json.dumps(key_data, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest(), key_data

    def get(self, key: str) -> dict[str, Any] | None:
        entry = self._entries.get(key)
        if entry is None:
            self.misses += 1
            return None
        self.hits += 1
        return deepcopy(entry["summary"])

    def put(self, key: str, key_data: dict[str, str], summary: dict[str, Any]) -> None:
        self._entries[key] = {"key": deepcopy(key_data), "summary": deepcopy(summary)}
        self.writes += 1
        self._save()

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"schema_version": "2.0.0", "entries": self._entries}
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.", suffix=".tmp", dir=self.path.parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
            os.replace(temporary_name, self.path)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)

    def stats(self) -> dict[str, Any]:
        lookups = self.hits + self.misses
        return {
            "hits": self.hits,
            "misses": self.misses,
            "writes": self.writes,
            "entries": len(self._entries),
            "hit_rate": round(self.hits / lookups, 4) if lookups else 0.0,
        }
