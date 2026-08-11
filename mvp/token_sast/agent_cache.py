"""Persistent cache and runtime wrapper for AI role calls."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .agent_backend import AgentBackend, AgentCallResult, AgentUsage
from .agent_contracts import load_agent_contract, validate_agent_output


class BudgetExceeded(RuntimeError):
    """Raised before an uncached backend call that would exceed its budget."""

    def __init__(
        self,
        *,
        role: str,
        reason: str,
        requested: int,
        remaining: int,
    ) -> None:
        self.role = role
        self.reason = reason
        self.requested = requested
        self.remaining = remaining
        super().__init__(
            f"agent budget exceeded for {role}: {reason} requires {requested}, "
            f"remaining {remaining}"
        )


# More explicit compatibility name for callers that prefer agent-scoped errors.
AgentBudgetExceeded = BudgetExceeded


@dataclass(frozen=True)
class AgentCallPreview:
    """Conservative pre-call estimate used for admission control."""

    role: str
    estimated_input_tokens: int
    reserved_output_tokens: int

    @property
    def reserved_tokens(self) -> int:
        return self.estimated_input_tokens + self.reserved_output_tokens


@dataclass(frozen=True)
class _AgentBudgetReservation:
    identifier: int
    preview: AgentCallPreview


class AgentCallBudget:
    """Cache-aware call and estimated-token admission for AI backends.

    Token admission reserves the estimated request input plus the backend's
    configured maximum output. Exact API usage replaces that reservation once
    the call completes. Call limits are therefore strict; token limits are
    conservative with respect to output and estimated for input.
    """

    def __init__(
        self,
        *,
        max_calls: int | None = None,
        max_tokens: int | None = None,
        default_max_output_tokens: int = 2_048,
    ) -> None:
        for name, value in (
            ("max_calls", max_calls),
            ("max_tokens", max_tokens),
            ("default_max_output_tokens", default_max_output_tokens),
        ):
            if value is not None and value < 0:
                raise ValueError(f"{name} must be non-negative")
        self.max_calls = max_calls
        self.max_tokens = max_tokens
        self.default_max_output_tokens = default_max_output_tokens
        self.consumed_calls = 0
        self.consumed_tokens = 0
        self.denied_calls = 0
        self.failed_calls = 0
        self.unknown_usage_tokens = 0
        self.actual_token_overrun = 0
        self._reserved_calls = 0
        self._reserved_tokens = 0
        self._next_identifier = 1
        self._active: dict[int, AgentCallPreview] = {}

    def preview(
        self,
        *,
        role: str,
        instructions: str,
        payload: dict[str, Any],
        schema: dict[str, Any],
        backend: AgentBackend,
    ) -> AgentCallPreview:
        request_input = {
            "instructions": instructions,
            "input": payload,
            "output_schema": schema,
        }
        configured_output_limit = getattr(
            backend, "max_output_tokens", self.default_max_output_tokens
        )
        if isinstance(configured_output_limit, bool) or not isinstance(
            configured_output_limit, int
        ):
            configured_output_limit = self.default_max_output_tokens
        return AgentCallPreview(
            role=role,
            estimated_input_tokens=_estimated_tokens(request_input),
            reserved_output_tokens=max(0, configured_output_limit),
        )

    def admit(self, preview: AgentCallPreview) -> _AgentBudgetReservation:
        calls_in_use = self.consumed_calls + self._reserved_calls
        if self.max_calls is not None and calls_in_use + 1 > self.max_calls:
            self.denied_calls += 1
            raise BudgetExceeded(
                role=preview.role,
                reason="calls",
                requested=1,
                remaining=max(0, self.max_calls - calls_in_use),
            )
        tokens_in_use = self.consumed_tokens + self._reserved_tokens
        if (
            self.max_tokens is not None
            and tokens_in_use + preview.reserved_tokens > self.max_tokens
        ):
            self.denied_calls += 1
            raise BudgetExceeded(
                role=preview.role,
                reason="estimated_tokens",
                requested=preview.reserved_tokens,
                remaining=max(0, self.max_tokens - tokens_in_use),
            )
        reservation = _AgentBudgetReservation(self._next_identifier, preview)
        self._next_identifier += 1
        self._active[reservation.identifier] = preview
        self._reserved_calls += 1
        self._reserved_tokens += preview.reserved_tokens
        return reservation

    def settle(self, reservation: _AgentBudgetReservation, usage: AgentUsage) -> None:
        preview = self._pop(reservation)
        self._reserved_calls -= 1
        self._reserved_tokens -= preview.reserved_tokens
        self.consumed_calls += 1
        self.consumed_tokens += usage.total_tokens
        if self.max_tokens is not None:
            self.actual_token_overrun = max(
                self.actual_token_overrun, self.consumed_tokens - self.max_tokens
            )

    def release(self, reservation: _AgentBudgetReservation) -> None:
        preview = self._pop(reservation)
        self._reserved_calls -= 1
        self._reserved_tokens -= preview.reserved_tokens

    def fail_after_dispatch(self, reservation: _AgentBudgetReservation) -> None:
        """Charge an attempted request conservatively when exact usage is unavailable."""

        preview = self._pop(reservation)
        self._reserved_calls -= 1
        self._reserved_tokens -= preview.reserved_tokens
        self.consumed_calls += 1
        self.failed_calls += 1
        self.consumed_tokens += preview.reserved_tokens
        self.unknown_usage_tokens += preview.reserved_tokens

    def _pop(self, reservation: _AgentBudgetReservation) -> AgentCallPreview:
        preview = self._active.pop(reservation.identifier, None)
        if preview is None:
            raise ValueError("agent budget reservation is no longer active")
        return preview

    def stats(self) -> dict[str, int | None]:
        return {
            "max_calls": self.max_calls,
            "max_tokens": self.max_tokens,
            "consumed_calls": self.consumed_calls,
            "consumed_tokens": self.consumed_tokens,
            "reserved_calls": self._reserved_calls,
            "reserved_tokens": self._reserved_tokens,
            "denied_calls": self.denied_calls,
            "failed_calls": self.failed_calls,
            "unknown_usage_tokens": self.unknown_usage_tokens,
            "actual_token_overrun": self.actual_token_overrun,
        }


class AgentResponseCache:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.entries: dict[str, dict[str, Any]] = {}
        self.hits = 0
        self.misses = 0
        self.writes = 0
        self.saved_input_tokens = 0
        self.saved_output_tokens = 0
        if path.exists():
            payload = json.loads(path.read_text(encoding="utf-8"))
            if payload.get("schema_version") == "1.0.0":
                self.entries = dict(payload.get("entries", {}))

    @staticmethod
    def make_key(
        *, backend_identity: str, role: str, instructions: str, payload: dict[str, Any], schema: dict[str, Any]
    ) -> tuple[str, dict[str, str]]:
        identity = {
            "backend": backend_identity,
            "role": role,
            "instructions_sha256": _sha(instructions),
            "payload_sha256": _sha(payload),
            "schema_sha256": _sha(schema),
        }
        return _sha(identity), identity

    def get(self, key: str) -> AgentCallResult | None:
        entry = self.entries.get(key)
        if entry is None:
            self.misses += 1
            return None
        self.hits += 1
        original_usage = AgentUsage.from_dict(entry.get("usage", {}))
        self.saved_input_tokens += original_usage.input_tokens
        self.saved_output_tokens += original_usage.output_tokens
        return AgentCallResult(
            output=deepcopy(entry["output"]),
            usage=AgentUsage(0, 0, 0, 0),
            backend=entry["backend"],
            model=entry["model"],
            response_id=entry.get("response_id"),
            duration_seconds=0.0,
            mocked=bool(entry["mocked"]),
            cached=True,
            saved_usage=original_usage,
        )

    def put(self, key: str, identity: dict[str, str], result: AgentCallResult) -> None:
        self.entries[key] = {
            "identity": identity,
            "output": deepcopy(result.output),
            "usage": result.usage.to_dict(),
            "backend": result.backend,
            "model": result.model,
            "response_id": result.response_id,
            "mocked": result.mocked,
        }
        self.writes += 1
        self._save()

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.", suffix=".tmp", dir=self.path.parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(
                    {"schema_version": "1.0.0", "entries": self.entries},
                    handle,
                    indent=2,
                    sort_keys=True,
                )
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
            "entries": len(self.entries),
            "hit_rate": round(self.hits / lookups, 4) if lookups else 0.0,
            "saved_input_tokens": self.saved_input_tokens,
            "saved_output_tokens": self.saved_output_tokens,
            "saved_tokens": self.saved_input_tokens + self.saved_output_tokens,
        }


class CachedAgentRuntime:
    """Load role contracts, enforce them, and avoid repeated model calls."""

    def __init__(
        self,
        backend: AgentBackend,
        cache: AgentResponseCache,
        budget: AgentCallBudget | None = None,
    ) -> None:
        self.backend = backend
        self.cache = cache
        self.budget = budget

    def call(self, role: str, payload: dict[str, Any]) -> AgentCallResult:
        instructions, schema = load_agent_contract(role)
        role_identity = getattr(self.backend, "cache_identity_for_role", None)
        backend_identity = (
            role_identity(role) if callable(role_identity) else self.backend.cache_identity
        )
        key, identity = self.cache.make_key(
            backend_identity=backend_identity,
            role=role,
            instructions=instructions,
            payload=payload,
            schema=schema,
        )
        cached = self.cache.get(key)
        if cached is not None:
            validate_agent_output(role, cached.output)
            return cached
        reservation = None
        if self.budget is not None:
            preview = self.budget.preview(
                role=role,
                instructions=instructions,
                payload=payload,
                schema=schema,
                backend=self.backend,
            )
            reservation = self.budget.admit(preview)
        try:
            result = self.backend.call(
                role=role,
                instructions=instructions,
                payload=payload,
                output_schema=schema,
            )
        except Exception:
            if self.budget is not None and reservation is not None:
                self.budget.fail_after_dispatch(reservation)
            raise
        if self.budget is not None and reservation is not None:
            self.budget.settle(reservation, result.usage)
        validate_agent_output(role, result.output)
        self.cache.put(key, identity, result)
        return result


def _sha(value: Any) -> str:
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _estimated_tokens(value: Any) -> int:
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return max(1, (len(value) + 3) // 4)
